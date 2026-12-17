import crypto from 'node:crypto';
import { chromium, type Browser, type BrowserContext, type Page, type Route } from 'playwright';
import {
  isHostAllowed,
  type AuditActor,
  type AuthFlow,
  type Core,
  type Site,
  type TwoFactorType,
} from '../core/index.js';
import { GmailReader } from '../twofactor/mail/gmail.js';
import type { MailReader } from '../twofactor/mail/types.js';
import { generateTotp } from '../twofactor/totp.js';

export type ContextFactory = (storageState?: string) => Promise<BrowserContext>;
export type ConfirmLoginFn = (site: Site, account: string) => Promise<boolean>;

export interface SessionManagerOptions {
  contextFactory?: ContextFactory;
  mailReader?: MailReader;
  mailPollIntervalMs?: number;
  mailPollTimeoutMs?: number;
  now?: () => number;
  idleTimeoutMs?: number;
  maxLifetimeMs?: number;
  navigationTimeoutMs?: number;
  headful?: boolean;
  humanWaitTimeoutMs?: number;
  maxSessions?: number;
  maxLoginAttempts?: number;
  loginRateLimitWindowMs?: number;
  onHumanWait?: () => void;
  auditActor?: AuditActor;
  loginAction?: string;
}

export interface LoginInput {
  siteId: number;
  account?: string;
  confirm?: ConfirmLoginFn;
}

export interface TwoFactorHint {
  mailSender?: string;
  mailSubject?: string;
  receivedAfter: string;
  codeTtlSeconds: number;
}

export type LoginResult =
  | {
      status: 'logged_in';
      sessionId: string;
      siteId: number;
      account: string;
    }
  | {
      status: '2fa_required';
      sessionId: string;
      method: TwoFactorType;
      next_action: string;
      hint?: TwoFactorHint;
    }
  | {
      status: 'human_required';
      message: string;
    }
  | {
      status: 'account_required';
      accounts: string[];
    }
  | {
      status: 'denied';
      message: string;
    }
  | {
      status: 'failed';
      message: string;
    };

export interface FetchPageResult {
  url: string;
  title: string;
  text: string;
  truncated: boolean;
}

export type Fetch2faCodeResult =
  | { code: string }
  | { status: 'expired' }
  | { status: 'not_found' };

type SessionState = 'logged_in' | 'awaiting_2fa';

interface ManagedSession {
  sessionId: string;
  siteId: number;
  credentialId: number;
  account: string;
  site: Site;
  authFlow: AuthFlow;
  context: BrowserContext;
  page: Page;
  state: SessionState;
  secrets: string[];
  failed2faAttempts: number;
  loginSubmittedAt: number;
  usedMessageIds: string[];
  createdAt: number;
  lastUsedAt: number;
}

type StorageStateParam = NonNullable<Parameters<Browser['newContext']>[0]>['storageState'];

const DEFAULT_IDLE_TIMEOUT_MS = 15 * 60 * 1000;
const DEFAULT_MAX_LIFETIME_MS = 60 * 60 * 1000;
const DEFAULT_NAVIGATION_TIMEOUT_MS = 30 * 1000;
const DEFAULT_HUMAN_WAIT_TIMEOUT_MS = 5 * 60 * 1000;
const DEFAULT_MAX_SESSIONS = 5;
const DEFAULT_MAX_LOGIN_ATTEMPTS = 5;
const DEFAULT_LOGIN_RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;
const DEFAULT_MAIL_POLL_INTERVAL_MS = 5 * 1000;
const DEFAULT_MAIL_POLL_TIMEOUT_MS = 60 * 1000;

const RATE_LIMIT_EXCLUDED_DETAILS: ReadonlySet<string> = new Set([
  'logged in using saved session',
  'rate limit exceeded',
  'user declined',
  'elicitation unsupported',
  'site disabled',
  'site not found',
  'usage_policy is disabled',
]);
const MAX_FETCH_TEXT_LENGTH = 50_000;
const MAX_2FA_FAILURES = 3;
const POLL_INTERVAL_MS = 50;
const CODE_PATTERN = /^[A-Za-z0-9-]{4,12}$/;

const SAFE_READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS']);
const EXEMPT_PROTOCOLS: ReadonlySet<string> = new Set(['data:', 'blob:', 'about:']);

const INTERACTIVE_2FA_METHODS: ReadonlySet<TwoFactorType> = new Set<TwoFactorType>([
  'email_code_ai',
  'email_code_server',
  'sms_code',
]);

function nextActionFor2fa(method: TwoFactorType): string {
  switch (method) {
    case 'email_code_server':
      return 'fetch_2fa_code を呼ぶ';
    case 'email_code_ai':
      return 'hint の条件でメールを探してコードを submit_2fa_code に渡す';
    case 'sms_code':
      return 'ユーザーに SMS のコードを尋ねて submit_2fa_code に渡す';
    default:
      return '認証コードを取得して submit_2fa_code に渡す';
  }
}

const EMAIL_2FA_METHODS: ReadonlySet<TwoFactorType> = new Set<TwoFactorType>([
  'email_code_ai',
  'email_code_server',
]);

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isAllowedHttpsUrl(rawUrl: string, allowedDomains: readonly string[]): boolean {
  try {
    const parsed = new URL(rawUrl);
    return (
      parsed.protocol === 'https:' &&
      parsed.hostname.length > 0 &&
      isHostAllowed(parsed.hostname, allowedDomains)
    );
  } catch {
    return false;
  }
}

function safeHostAndPath(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.hostname}${parsed.pathname}`;
  } catch {
    return 'invalid-url';
  }
}

function redactSecrets(text: string, secrets: readonly string[]): string {
  let result = text;
  for (const secret of secrets) {
    if (secret.length > 0 && result.includes(secret)) {
      result = result.split(secret).join('[REDACTED]');
    }
  }
  return result;
}

async function isVisibleSafe(page: Page, selector: string): Promise<boolean> {
  try {
    return await page.locator(selector).first().isVisible();
  } catch {
    return false;
  }
}

async function safeCloseContext(context: BrowserContext): Promise<void> {
  try {
    await context.close();
  } catch {
    // Ignore close errors during cleanup
  }
}

function compilePattern(pattern: string | undefined): RegExp | null {
  if (!pattern) {
    return null;
  }
  try {
    return new RegExp(pattern);
  } catch {
    return null;
  }
}

export class SessionManager {
  private readonly core: Core;
  private readonly customContextFactory?: ContextFactory;
  private readonly mailReader: MailReader;
  private readonly mailPollIntervalMs: number;
  private readonly mailPollTimeoutMs: number;
  private readonly now: () => number;
  private readonly idleTimeoutMs: number;
  private readonly maxLifetimeMs: number;
  private readonly navigationTimeoutMs: number;
  private readonly headful: boolean;
  private readonly humanWaitTimeoutMs: number;
  private readonly maxSessions: number;
  private readonly maxLoginAttempts: number;
  private readonly loginRateLimitWindowMs: number;
  private readonly onHumanWait?: () => void;
  private readonly auditActor: AuditActor;
  private readonly loginAction: string;

  private browserPromise: Promise<Browser> | null = null;
  private readonly sessions = new Map<string, ManagedSession>();
  private sweepTimer: ReturnType<typeof setInterval> | null = null;

  constructor(core: Core, options: SessionManagerOptions = {}) {
    this.core = core;
    this.customContextFactory = options.contextFactory;
    this.mailReader = options.mailReader ?? new GmailReader(core.mailAccounts);
    this.mailPollIntervalMs = options.mailPollIntervalMs ?? DEFAULT_MAIL_POLL_INTERVAL_MS;
    this.mailPollTimeoutMs = options.mailPollTimeoutMs ?? DEFAULT_MAIL_POLL_TIMEOUT_MS;
    this.now = options.now ?? (() => Date.now());
    this.idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
    this.maxLifetimeMs = options.maxLifetimeMs ?? DEFAULT_MAX_LIFETIME_MS;
    this.navigationTimeoutMs = options.navigationTimeoutMs ?? DEFAULT_NAVIGATION_TIMEOUT_MS;
    this.headful = options.headful ?? false;
    this.humanWaitTimeoutMs = options.humanWaitTimeoutMs ?? DEFAULT_HUMAN_WAIT_TIMEOUT_MS;
    this.maxSessions = options.maxSessions ?? DEFAULT_MAX_SESSIONS;
    this.maxLoginAttempts = options.maxLoginAttempts ?? DEFAULT_MAX_LOGIN_ATTEMPTS;
    this.loginRateLimitWindowMs =
      options.loginRateLimitWindowMs ?? DEFAULT_LOGIN_RATE_LIMIT_WINDOW_MS;
    this.onHumanWait = options.onHumanWait;
    this.auditActor = options.auditActor ?? 'ai';
    this.loginAction = options.loginAction ?? 'login';

    const intervalMs = Math.min(60_000, Math.max(1000, Math.floor(this.idleTimeoutMs / 2)));
    this.sweepTimer = setInterval(() => {
      void this.sweepExpired();
    }, intervalMs);
    this.sweepTimer.unref();
  }

  private async attachRequestGuard(context: BrowserContext, site: Site): Promise<void> {
    const loggedHosts = new Set<string>();

    const guard = async (route: Route): Promise<void> => {
      const request = route.request();
      const rawUrl = request.url();

      let parsed: URL | null = null;
      try {
        parsed = new URL(rawUrl);
      } catch {
        parsed = null;
      }

      if (parsed && EXEMPT_PROTOCOLS.has(parsed.protocol)) {
        await route.fallback();
        return;
      }

      const isAllowed =
        parsed !== null &&
        parsed.protocol === 'https:' &&
        parsed.hostname.length > 0 &&
        isHostAllowed(parsed.hostname, site.allowedDomains);

      if (isAllowed) {
        await route.fallback();
        return;
      }

      let isMainFrameNavigation = false;
      if (request.isNavigationRequest()) {
        try {
          const frame = request.frame();
          isMainFrameNavigation = frame === frame.page().mainFrame();
        } catch {
          isMainFrameNavigation = true;
        }
      }

      const method = request.method().toUpperCase();
      const isUnsafeMethod = !SAFE_READ_METHODS.has(method);

      if (isMainFrameNavigation || isUnsafeMethod) {
        const host = parsed && parsed.hostname.length > 0 ? parsed.hostname : 'invalid-url';
        if (!loggedHosts.has(host)) {
          loggedHosts.add(host);
          this.logAudit('blocked_request', site.id, 'denied', `${host} ${method}`);
        }
        await route.abort('blockedbyclient');
        return;
      }

      await route.fallback();
    };

    await context.route('**/*', guard);
  }

  private async createContext(site: Site, storageState?: string): Promise<BrowserContext> {
    let context: BrowserContext;
    if (this.customContextFactory) {
      context = await this.customContextFactory(storageState);
    } else {
      if (!this.browserPromise) {
        const headless = !(this.headful || process.env.PASS_PASS_HEADFUL === '1');
        this.browserPromise = chromium.launch({ headless });
      }
      const browser = await this.browserPromise;
      if (storageState !== undefined) {
        const parsed = JSON.parse(storageState) as StorageStateParam;
        context = await browser.newContext({ storageState: parsed });
      } else {
        context = await browser.newContext();
      }
    }

    await this.attachRequestGuard(context, site);
    return context;
  }

  private isSessionExpired(session: ManagedSession, currentTime: number): boolean {
    return (
      currentTime - session.lastUsedAt > this.idleTimeoutMs ||
      currentTime - session.createdAt > this.maxLifetimeMs
    );
  }

  private async destroySession(sessionId: string): Promise<boolean> {
    const session = this.sessions.get(sessionId);
    if (!session) {
      return false;
    }
    this.sessions.delete(sessionId);
    await safeCloseContext(session.context);
    return true;
  }

  async sweepExpired(): Promise<void> {
    const currentTime = this.now();
    const expiredIds: string[] = [];
    for (const [id, session] of this.sessions.entries()) {
      if (this.isSessionExpired(session, currentTime)) {
        expiredIds.push(id);
      }
    }
    for (const id of expiredIds) {
      await this.destroySession(id);
    }
  }

  private async getActiveSession(sessionId: string): Promise<ManagedSession | null> {
    const session = this.sessions.get(sessionId);
    if (!session) {
      return null;
    }
    const currentTime = this.now();
    if (this.isSessionExpired(session, currentTime)) {
      await this.destroySession(sessionId);
      return null;
    }
    return session;
  }

  private logAudit(
    action: string,
    siteId: number | null,
    result: string,
    detail?: string,
  ): void {
    this.core.audit.log({
      at: new Date(this.now()).toISOString(),
      actor: this.auditActor,
      action,
      siteId,
      result,
      detail,
    });
  }

  private checkLoginRateLimit(siteId: number): { limited: boolean; waitMinutes: number } {
    if (this.auditActor !== 'ai' || this.loginAction !== 'login') {
      return { limited: false, waitMinutes: 0 };
    }
    const currentTime = this.now();
    const sinceIso = new Date(currentTime - this.loginRateLimitWindowMs).toISOString();
    const recent = this.core.audit.listRecentBySiteAction(siteId, 'ai', 'login', sinceIso);
    const counted = recent.filter(
      (entry) =>
        entry.result !== 'account_required' &&
        (entry.detail === null || !RATE_LIMIT_EXCLUDED_DETAILS.has(entry.detail)),
    );

    if (counted.length < this.maxLoginAttempts) {
      return { limited: false, waitMinutes: 0 };
    }

    const oldestRelevant = counted[counted.length - this.maxLoginAttempts];
    const oldestMs = oldestRelevant ? Date.parse(oldestRelevant.at) : currentTime;
    const remainingMs = Math.max(
      1000,
      (Number.isFinite(oldestMs) ? oldestMs : currentTime) +
        this.loginRateLimitWindowMs -
        currentTime,
    );
    const waitMinutes = Math.max(1, Math.ceil(remainingMs / 60_000));
    return { limited: true, waitMinutes };
  }

  private async checkExplicitSuccess(
    page: Page,
    site: Site,
    successRegex: RegExp | null,
  ): Promise<boolean> {
    if (site.loginConfig.successSelector) {
      if (await isVisibleSafe(page, site.loginConfig.successSelector)) {
        return true;
      }
    }
    if (successRegex && successRegex.test(page.url())) {
      return true;
    }
    return false;
  }

  private async checkTwoFactorVisible(
    page: Page,
    site: Site,
    authFlow: AuthFlow,
  ): Promise<boolean> {
    if (site.loginConfig.twoFactorSelector) {
      if (await isVisibleSafe(page, site.loginConfig.twoFactorSelector)) {
        return true;
      }
    }
    if (authFlow.codeInputSelector) {
      if (await isVisibleSafe(page, authFlow.codeInputSelector)) {
        return true;
      }
    }
    return false;
  }

  private async trySavedSession(
    site: Site,
    savedState: string,
  ): Promise<{ context: BrowserContext; page: Page } | null> {
    let context: BrowserContext | null = null;
    try {
      context = await this.createContext(site, savedState);
      const page = await context.newPage();
      await page.goto(site.loginUrl, {
        waitUntil: 'domcontentloaded',
        timeout: this.navigationTimeoutMs,
      });

      const successRegex = compilePattern(site.loginConfig.successUrlPattern);
      const hasExplicitSuccess = Boolean(
        site.loginConfig.successSelector || site.loginConfig.successUrlPattern,
      );
      const deadline = Date.now() + Math.min(3_000, this.navigationTimeoutMs);

      while (true) {
        const currentUrl = page.url();
        if (isAllowedHttpsUrl(currentUrl, site.allowedDomains)) {
          if (await this.checkExplicitSuccess(page, site, successRegex)) {
            return { context, page };
          }
          if (!hasExplicitSuccess) {
            const passwordVisible = await isVisibleSafe(page, site.loginConfig.passwordSelector);
            if (currentUrl !== site.loginUrl && !passwordVisible) {
              return { context, page };
            }
          }
        }

        // If the login password input is already visible, saved session is not logged in
        if (await isVisibleSafe(page, site.loginConfig.passwordSelector)) {
          await safeCloseContext(context);
          return null;
        }

        if (Date.now() >= deadline) {
          await safeCloseContext(context);
          return null;
        }
        await sleep(Math.min(POLL_INTERVAL_MS, Math.max(1, deadline - Date.now())));
      }
    } catch {
      if (context) {
        await safeCloseContext(context);
      }
      return null;
    }
  }

  private async waitForLoginOutcome(
    page: Page,
    site: Site,
    authFlow: AuthFlow,
  ): Promise<'logged_in' | '2fa' | 'timeout'> {
    const successRegex = compilePattern(site.loginConfig.successUrlPattern);
    const hasExplicitSuccess = Boolean(
      site.loginConfig.successSelector || site.loginConfig.successUrlPattern,
    );
    const deadline = Date.now() + this.navigationTimeoutMs;

    while (true) {
      if (await this.checkExplicitSuccess(page, site, successRegex)) {
        return 'logged_in';
      }

      if (await this.checkTwoFactorVisible(page, site, authFlow)) {
        return '2fa';
      }

      if (!hasExplicitSuccess) {
        const currentUrl = page.url();
        if (currentUrl !== site.loginUrl) {
          const passwordVisible = await isVisibleSafe(page, site.loginConfig.passwordSelector);
          if (!passwordVisible) {
            return 'logged_in';
          }
        }
      }

      if (Date.now() >= deadline) {
        return 'timeout';
      }
      await sleep(Math.min(POLL_INTERVAL_MS, Math.max(1, deadline - Date.now())));
    }
  }

  private async waitForPost2faOutcome(
    page: Page,
    site: Site,
    codeInputSelector: string,
    beforeUrl: string,
  ): Promise<'logged_in' | 'timeout'> {
    const successRegex = compilePattern(site.loginConfig.successUrlPattern);
    const hasExplicitSuccess = Boolean(
      site.loginConfig.successSelector || site.loginConfig.successUrlPattern,
    );
    const deadline = Date.now() + this.navigationTimeoutMs;

    while (true) {
      if (await this.checkExplicitSuccess(page, site, successRegex)) {
        return 'logged_in';
      }

      if (!hasExplicitSuccess) {
        const currentUrl = page.url();
        if (currentUrl !== beforeUrl) {
          const codeVisible = await isVisibleSafe(page, codeInputSelector);
          if (!codeVisible) {
            return 'logged_in';
          }
        }
      }

      if (Date.now() >= deadline) {
        return 'timeout';
      }
      await sleep(Math.min(POLL_INTERVAL_MS, Math.max(1, deadline - Date.now())));
    }
  }

  private async waitForHumanOutcome(
    page: Page,
    site: Site,
    authFlow: AuthFlow,
    beforeUrl: string,
  ): Promise<'logged_in' | 'timeout'> {
    const successRegex = compilePattern(site.loginConfig.successUrlPattern);
    const hasExplicitSuccess = Boolean(
      site.loginConfig.successSelector || site.loginConfig.successUrlPattern,
    );
    const deadline = Date.now() + this.humanWaitTimeoutMs;

    while (true) {
      if (page.isClosed()) {
        return 'timeout';
      }

      if (await this.checkExplicitSuccess(page, site, successRegex)) {
        return 'logged_in';
      }

      if (!hasExplicitSuccess) {
        const currentUrl = page.url();
        if (currentUrl !== site.loginUrl && currentUrl !== beforeUrl) {
          const passwordVisible = await isVisibleSafe(page, site.loginConfig.passwordSelector);
          const twoFactorVisible = await this.checkTwoFactorVisible(page, site, authFlow);
          if (!passwordVisible && !twoFactorVisible) {
            return 'logged_in';
          }
        }
      }

      if (Date.now() >= deadline) {
        return 'timeout';
      }
      await sleep(Math.min(POLL_INTERVAL_MS, Math.max(1, deadline - Date.now())));
    }
  }

  async login(input: LoginInput): Promise<LoginResult> {
    await this.sweepExpired();

    const site = this.core.sites.get(input.siteId);
    if (!site) {
      this.logAudit(this.loginAction, input.siteId, 'denied', 'site not found');
      return { status: 'denied', message: '指定されたサイトが見つかりません' };
    }
    if (!site.enabled) {
      this.logAudit(this.loginAction, site.id, 'denied', 'site disabled');
      return { status: 'denied', message: '指定されたサイトは無効化されています' };
    }
    if (site.usagePolicy === 'disabled') {
      this.logAudit(this.loginAction, site.id, 'denied', 'usage_policy is disabled');
      return { status: 'denied', message: 'このサイトはポリシーによりログインが禁止されています' };
    }
    // usage_policy === 'read_only' は現状の MCP ツールがすべて読み取り専用のため normal と同等に扱う
    if (site.usagePolicy === 'confirm' && !input.confirm) {
      this.logAudit(this.loginAction, site.id, 'denied', 'elicitation unsupported');
      return {
        status: 'denied',
        message: 'このサイトは確認が必要ですが、クライアントが確認機能に対応していません',
      };
    }

    const rateLimit = this.checkLoginRateLimit(site.id);
    if (rateLimit.limited) {
      this.logAudit(this.loginAction, site.id, 'denied', 'rate limit exceeded');
      return {
        status: 'denied',
        message: `短時間にログインを繰り返したため一時停止中です。${rateLimit.waitMinutes} 分後に再試行してください`,
      };
    }

    const enabledCreds = this.core.credentials.listBySite(site.id, { enabledOnly: true });
    let selectedCred = enabledCreds[0];

    if (input.account !== undefined) {
      selectedCred = enabledCreds.find((c) => c.label === input.account);
      if (!selectedCred) {
        this.logAudit(this.loginAction, site.id, 'error', 'account credential not found');
        return { status: 'failed', message: '指定されたアカウントの有効な認証情報が見つかりません' };
      }
    } else {
      if (enabledCreds.length === 0) {
        this.logAudit(this.loginAction, site.id, 'error', 'no enabled credentials');
        return { status: 'failed', message: '有効な認証情報が登録されていません' };
      }
      if (enabledCreds.length > 1) {
        this.logAudit(this.loginAction, site.id, 'account_required', 'multiple accounts available');
        return {
          status: 'account_required',
          accounts: enabledCreds.map((c) => c.label),
        };
      }
    }

    if (!selectedCred) {
      this.logAudit(this.loginAction, site.id, 'error', 'no credential selected');
      return { status: 'failed', message: '有効な認証情報が登録されていません' };
    }

    if (site.usagePolicy === 'confirm' && input.confirm) {
      let approved = false;
      try {
        approved = await input.confirm(site, selectedCred.label);
      } catch {
        approved = false;
      }
      if (!approved) {
        this.logAudit(this.loginAction, site.id, 'denied', 'user declined');
        return { status: 'denied', message: 'ユーザーが許可しませんでした' };
      }
    }

    if (this.sessions.size >= this.maxSessions) {
      this.logAudit(this.loginAction, site.id, 'error', 'max sessions limit reached');
      return {
        status: 'failed',
        message: '開いているセッションが多すぎます。close_session で不要なセッションを閉じてください',
      };
    }

    let decrypted: ReturnType<Core['credentials']['getDecrypted']>;
    try {
      decrypted = this.core.credentials.getDecrypted(selectedCred.id);
    } catch {
      this.logAudit(this.loginAction, site.id, 'error', 'credential decryption failed');
      return {
        status: 'failed',
        message:
          '認証情報を復号できませんでした。暗号鍵を入れ替えた場合は MCP サーバーを再起動してください',
      };
    }
    if (!decrypted) {
      this.logAudit(this.loginAction, site.id, 'error', 'credential decryption failed');
      return { status: 'failed', message: '認証情報の読み込みに失敗しました' };
    }

    const secrets: string[] = [decrypted.password];
    if (decrypted.totpSecret !== null && decrypted.totpSecret.length > 0) {
      secrets.push(decrypted.totpSecret);
    }

    const authFlow = this.core.authFlows.get(site.id);

    // Try reusing saved storageState first
    const savedState = this.core.sessionStates.load(selectedCred.id);
    if (savedState !== null) {
      const reused = await this.trySavedSession(site, savedState);
      if (reused) {
        const stateJson = JSON.stringify(await reused.context.storageState());
        this.core.sessionStates.save(selectedCred.id, stateJson);

        const sessionId = crypto.randomUUID();
        const ts = this.now();
        this.sessions.set(sessionId, {
          sessionId,
          siteId: site.id,
          credentialId: selectedCred.id,
          account: selectedCred.label,
          site,
          authFlow,
          context: reused.context,
          page: reused.page,
          state: 'logged_in',
          secrets,
          failed2faAttempts: 0,
          loginSubmittedAt: ts,
          usedMessageIds: [],
          createdAt: ts,
          lastUsedAt: ts,
        });

        this.logAudit(this.loginAction, site.id, 'ok', 'logged in using saved session');
        return {
          status: 'logged_in',
          sessionId,
          siteId: site.id,
          account: selectedCred.label,
        };
      }
    }

    // Fresh login in a new context
    let context: BrowserContext | null = null;
    try {
      context = await this.createContext(site);
      const page = await context.newPage();

      try {
        await page.goto(site.loginUrl, {
          waitUntil: 'domcontentloaded',
          timeout: this.navigationTimeoutMs,
        });
      } catch {
        await safeCloseContext(context);
        this.logAudit(this.loginAction, site.id, 'error', 'failed to open login url');
        return { status: 'failed', message: 'ログインページを開けませんでした' };
      }

      if (!isAllowedHttpsUrl(page.url(), site.allowedDomains)) {
        await safeCloseContext(context);
        this.logAudit(
          this.loginAction,
          site.id,
          'denied',
          `login redirected outside allowed domains: ${safeHostAndPath(page.url())}`,
        );
        return { status: 'failed', message: 'ログインページが許可ドメイン外にリダイレクトされました' };
      }

      // Fill username
      try {
        const usernameLocator = page.locator(site.loginConfig.usernameSelector).first();
        await usernameLocator.waitFor({ state: 'visible', timeout: this.navigationTimeoutMs });
        if (!isAllowedHttpsUrl(page.url(), site.allowedDomains)) {
          await safeCloseContext(context);
          this.logAudit(this.loginAction, site.id, 'denied', 'redirected before username fill');
          return { status: 'failed', message: 'ログインページが許可ドメイン外にリダイレクトされました' };
        }
        await usernameLocator.fill(decrypted.username, { timeout: this.navigationTimeoutMs });
      } catch {
        await safeCloseContext(context);
        this.logAudit(this.loginAction, site.id, 'error', 'username selector not found');
        return { status: 'failed', message: 'ユーザー名の入力欄が見つかりません' };
      }

      // Fill password
      try {
        const passwordLocator = page.locator(site.loginConfig.passwordSelector).first();
        await passwordLocator.waitFor({ state: 'visible', timeout: this.navigationTimeoutMs });
        if (!isAllowedHttpsUrl(page.url(), site.allowedDomains)) {
          await safeCloseContext(context);
          this.logAudit(this.loginAction, site.id, 'denied', 'redirected before password fill');
          return { status: 'failed', message: 'ログインページが許可ドメイン外にリダイレクトされました' };
        }
        await passwordLocator.fill(decrypted.password, { timeout: this.navigationTimeoutMs });
      } catch {
        await safeCloseContext(context);
        this.logAudit(this.loginAction, site.id, 'error', 'password selector not found');
        return { status: 'failed', message: 'パスワードの入力欄が見つかりません' };
      }

      const submittedAtMs = this.now();
      const submittedAt = new Date(submittedAtMs).toISOString();

      // Click submit
      try {
        const submitLocator = page.locator(site.loginConfig.submitSelector).first();
        await submitLocator.waitFor({ state: 'visible', timeout: this.navigationTimeoutMs });
        if (!isAllowedHttpsUrl(page.url(), site.allowedDomains)) {
          await safeCloseContext(context);
          this.logAudit(this.loginAction, site.id, 'denied', 'redirected before submit');
          return { status: 'failed', message: 'ログインページが許可ドメイン外にリダイレクトされました' };
        }
        await submitLocator.click({ timeout: this.navigationTimeoutMs });
      } catch {
        await safeCloseContext(context);
        this.logAudit(this.loginAction, site.id, 'error', 'submit selector not found');
        return { status: 'failed', message: 'ログイン送信ボタンが見つかりません' };
      }

      const outcome = await this.waitForLoginOutcome(page, site, authFlow);

      if (outcome === 'logged_in') {
        if (!isAllowedHttpsUrl(page.url(), site.allowedDomains)) {
          await safeCloseContext(context);
          this.logAudit(this.loginAction, site.id, 'denied', 'post-login url outside allowed domains');
          return { status: 'failed', message: 'ログイン後の遷移先が許可ドメイン外です' };
        }

        const stateJson = JSON.stringify(await context.storageState());
        this.core.sessionStates.save(selectedCred.id, stateJson);

        const sessionId = crypto.randomUUID();
        const ts = this.now();
        this.sessions.set(sessionId, {
          sessionId,
          siteId: site.id,
          credentialId: selectedCred.id,
          account: selectedCred.label,
          site,
          authFlow,
          context,
          page,
          state: 'logged_in',
          secrets,
          failed2faAttempts: 0,
          loginSubmittedAt: submittedAtMs,
          usedMessageIds: [],
          createdAt: ts,
          lastUsedAt: ts,
        });

        this.logAudit(this.loginAction, site.id, 'ok', 'logged in');
        return {
          status: 'logged_in',
          sessionId,
          siteId: site.id,
          account: selectedCred.label,
        };
      }

      if (outcome === '2fa') {
        const sessionId = crypto.randomUUID();
        const ts = this.now();

        // TOTP with configured secret: generate and submit automatically without AI involvement
        if (
          authFlow.twoFactorType === 'totp' &&
          decrypted.totpSecret !== null &&
          decrypted.totpSecret.length > 0
        ) {
          const codeInputSelector = authFlow.codeInputSelector;
          const codeSubmitSelector = authFlow.codeSubmitSelector;
          if (!codeInputSelector || !codeSubmitSelector) {
            await safeCloseContext(context);
            this.logAudit('totp_auto', site.id, 'error', 'totp selectors not configured');
            return { status: 'failed', message: 'TOTP のセレクタが設定されていません' };
          }
          if (!isAllowedHttpsUrl(page.url(), site.allowedDomains)) {
            await safeCloseContext(context);
            this.logAudit('totp_auto', site.id, 'denied', 'totp page outside allowed domains');
            return { status: 'failed', message: '2 段階認証ページが許可ドメイン外です' };
          }

          let totpCode: string;
          try {
            totpCode = generateTotp(decrypted.totpSecret, this.now());
          } catch {
            await safeCloseContext(context);
            this.logAudit('totp_auto', site.id, 'error', 'totp code generation failed');
            return { status: 'failed', message: 'TOTP コードの生成に失敗しました' };
          }

          const beforeTotpUrl = page.url();
          try {
            const codeInput = page.locator(codeInputSelector).first();
            await codeInput.waitFor({ state: 'visible', timeout: this.navigationTimeoutMs });
            await codeInput.fill(totpCode, { timeout: this.navigationTimeoutMs });

            const submitBtn = page.locator(codeSubmitSelector).first();
            await submitBtn.waitFor({ state: 'visible', timeout: this.navigationTimeoutMs });
            await submitBtn.click({ timeout: this.navigationTimeoutMs });
          } catch {
            await safeCloseContext(context);
            this.logAudit('totp_auto', site.id, 'error', 'totp input or submit selector not found');
            return { status: 'failed', message: 'TOTP の入力欄または送信ボタンが見つかりません' };
          }

          const totpOutcome = await this.waitForPost2faOutcome(
            page,
            site,
            codeInputSelector,
            beforeTotpUrl,
          );
          if (totpOutcome === 'logged_in') {
            if (!isAllowedHttpsUrl(page.url(), site.allowedDomains)) {
              await safeCloseContext(context);
              this.logAudit('totp_auto', site.id, 'denied', 'post-totp url outside allowed domains');
              return { status: 'failed', message: '認証後の遷移先が許可ドメイン外です' };
            }

            const stateJson = JSON.stringify(await context.storageState());
            this.core.sessionStates.save(selectedCred.id, stateJson);

            const completedAt = this.now();
            this.sessions.set(sessionId, {
              sessionId,
              siteId: site.id,
              credentialId: selectedCred.id,
              account: selectedCred.label,
              site,
              authFlow,
              context,
              page,
              state: 'logged_in',
              secrets,
              failed2faAttempts: 0,
              loginSubmittedAt: submittedAtMs,
              usedMessageIds: [],
              createdAt: completedAt,
              lastUsedAt: completedAt,
            });

            this.logAudit('totp_auto', site.id, 'ok', 'totp auto verified');
            this.logAudit(this.loginAction, site.id, 'ok', 'logged in via totp_auto');
            return {
              status: 'logged_in',
              sessionId,
              siteId: site.id,
              account: selectedCred.label,
            };
          }

          await safeCloseContext(context);
          this.logAudit('totp_auto', site.id, 'error', 'totp auto verification failed');
          this.logAudit(this.loginAction, site.id, 'error', 'totp auto verification failed');
          return { status: 'failed', message: 'TOTP による自動認証に失敗しました' };
        }

        if (INTERACTIVE_2FA_METHODS.has(authFlow.twoFactorType)) {
          this.sessions.set(sessionId, {
            sessionId,
            siteId: site.id,
            credentialId: selectedCred.id,
            account: selectedCred.label,
            site,
            authFlow,
            context,
            page,
            state: 'awaiting_2fa',
            secrets,
            failed2faAttempts: 0,
            loginSubmittedAt: submittedAtMs,
            usedMessageIds: [],
            createdAt: ts,
            lastUsedAt: ts,
          });

          const hint: TwoFactorHint | undefined = EMAIL_2FA_METHODS.has(authFlow.twoFactorType)
            ? {
                ...(authFlow.mailSender !== null ? { mailSender: authFlow.mailSender } : {}),
                ...(authFlow.mailSubjectPattern !== null
                  ? { mailSubject: authFlow.mailSubjectPattern }
                  : {}),
                receivedAfter: submittedAt,
                codeTtlSeconds: authFlow.codeTtlSeconds,
              }
            : undefined;

          this.logAudit(
            this.loginAction,
            site.id,
            '2fa_required',
            `method=${authFlow.twoFactorType}`,
          );
          return {
            status: '2fa_required',
            sessionId,
            method: authFlow.twoFactorType,
            next_action: nextActionFor2fa(authFlow.twoFactorType),
            ...(hint !== undefined ? { hint } : {}),
          };
        }

        if (this.headful) {
          this.onHumanWait?.();
          const beforeHumanUrl = page.url();
          const humanOutcome = await this.waitForHumanOutcome(page, site, authFlow, beforeHumanUrl);
          if (humanOutcome === 'logged_in') {
            if (!isAllowedHttpsUrl(page.url(), site.allowedDomains)) {
              await safeCloseContext(context);
              this.logAudit(
                this.loginAction,
                site.id,
                'denied',
                'post-human-auth url outside allowed domains',
              );
              return { status: 'failed', message: '認証後の遷移先が許可ドメイン外です' };
            }

            const stateJson = JSON.stringify(await context.storageState());
            this.core.sessionStates.save(selectedCred.id, stateJson);

            const completedAt = this.now();
            this.sessions.set(sessionId, {
              sessionId,
              siteId: site.id,
              credentialId: selectedCred.id,
              account: selectedCred.label,
              site,
              authFlow,
              context,
              page,
              state: 'logged_in',
              secrets,
              failed2faAttempts: 0,
              loginSubmittedAt: submittedAtMs,
              usedMessageIds: [],
              createdAt: completedAt,
              lastUsedAt: completedAt,
            });

            this.logAudit(this.loginAction, site.id, 'ok', 'logged in after human authentication');
            return {
              status: 'logged_in',
              sessionId,
              siteId: site.id,
              account: selectedCred.label,
            };
          }

          await safeCloseContext(context);
          this.logAudit(this.loginAction, site.id, 'error', 'human authentication timed out');
          return {
            status: 'failed',
            message: 'ブラウザでの認証が時間内に完了しませんでした',
          };
        }

        await safeCloseContext(context);
        this.logAudit(
          this.loginAction,
          site.id,
          'human_required',
          `method=${authFlow.twoFactorType}`,
        );
        const labelPart =
          selectedCred.label === 'default' ? '' : ` --label ${selectedCred.label}`;
        return {
          status: 'human_required',
          message: `管理者が pass-pass login-test ${site.id}${labelPart} --headful を実行し、表示されたブラウザで認証を完了してください。完了後は保存済みのログイン状態で login できます`,
        };
      }

      await safeCloseContext(context);
      this.logAudit(this.loginAction, site.id, 'error', 'login outcome timed out');
      return { status: 'failed', message: 'ログインの成否を判定できませんでした' };
    } catch {
      if (context) {
        await safeCloseContext(context);
      }
      this.logAudit(this.loginAction, site.id, 'error', 'unexpected login error');
      return { status: 'failed', message: 'ログイン処理中にエラーが発生しました' };
    }
  }

  async fetch2faCode(sessionId: string): Promise<Fetch2faCodeResult> {
    const session = await this.getActiveSession(sessionId);
    if (!session) {
      throw new Error('セッションが見つからないか期限切れです');
    }
    if (
      session.state !== 'awaiting_2fa' ||
      session.authFlow.twoFactorType !== 'email_code_server'
    ) {
      throw new Error('このセッションは email_code_server の 2 段階認証待ちではありません');
    }

    const { mailAccount, mailSender, mailSubjectPattern, codeRegex, codeTtlSeconds } =
      session.authFlow;
    if (!mailAccount || !mailSender || !codeRegex) {
      throw new Error('メールによる 2 段階認証設定が不完全です');
    }

    session.lastUsedAt = this.now();
    const ttlMs = codeTtlSeconds * 1000;
    const pollDeadline = Date.now() + this.mailPollTimeoutMs;

    while (true) {
      if (this.now() - session.loginSubmittedAt > ttlMs) {
        this.logAudit('fetch_2fa_code', session.siteId, 'expired', '2fa code ttl expired');
        return { status: 'expired' };
      }

      const found = await this.mailReader.findCode({
        account: mailAccount,
        sender: mailSender,
        subjectContains: mailSubjectPattern,
        receivedAfter: new Date(session.loginSubmittedAt),
        codeRegex,
        excludeMessageIds: [...session.usedMessageIds],
      });

      if (found) {
        session.usedMessageIds.push(found.messageId);
        session.lastUsedAt = this.now();
        this.logAudit('fetch_2fa_code', session.siteId, 'ok', 'fetched 2fa code from mail');
        return { code: found.code };
      }

      if (Date.now() >= pollDeadline) {
        break;
      }

      await sleep(Math.min(this.mailPollIntervalMs, Math.max(1, pollDeadline - Date.now())));
    }

    if (this.now() - session.loginSubmittedAt > ttlMs) {
      this.logAudit('fetch_2fa_code', session.siteId, 'expired', '2fa code ttl expired');
      return { status: 'expired' };
    }

    this.logAudit('fetch_2fa_code', session.siteId, 'not_found', '2fa code mail not found');
    return { status: 'not_found' };
  }

  async submit2faCode(sessionId: string, code: string): Promise<LoginResult> {
    const session = await this.getActiveSession(sessionId);
    if (!session) {
      throw new Error('セッションが見つからないか期限切れです');
    }
    if (session.state !== 'awaiting_2fa') {
      throw new Error('このセッションは 2 段階認証の入力待ちではありません');
    }

    if (!CODE_PATTERN.test(code)) {
      this.logAudit('submit_2fa_code', session.siteId, 'error', 'invalid 2fa code format');
      throw new Error('2 段階認証コードの形式が不正です');
    }

    const codeInputSelector = session.authFlow.codeInputSelector;
    const codeSubmitSelector = session.authFlow.codeSubmitSelector;
    if (!codeInputSelector || !codeSubmitSelector) {
      this.logAudit('submit_2fa_code', session.siteId, 'error', '2fa selectors not configured');
      throw new Error('2 段階認証のセレクタが設定されていません');
    }

    session.lastUsedAt = this.now();

    if (!isAllowedHttpsUrl(session.page.url(), session.site.allowedDomains)) {
      await this.destroySession(sessionId);
      this.logAudit('submit_2fa_code', session.siteId, 'denied', '2fa page outside allowed domains');
      return { status: 'failed', message: '2 段階認証ページが許可ドメイン外です' };
    }

    const beforeUrl = session.page.url();

    try {
      const codeInput = session.page.locator(codeInputSelector).first();
      await codeInput.waitFor({ state: 'visible', timeout: this.navigationTimeoutMs });
      await codeInput.fill(code, { timeout: this.navigationTimeoutMs });

      const submitBtn = session.page.locator(codeSubmitSelector).first();
      await submitBtn.waitFor({ state: 'visible', timeout: this.navigationTimeoutMs });
      await submitBtn.click({ timeout: this.navigationTimeoutMs });
    } catch {
      return this.record2faFailure(session, '2fa input or submit selector not found');
    }

    const outcome = await this.waitForPost2faOutcome(
      session.page,
      session.site,
      codeInputSelector,
      beforeUrl,
    );

    if (outcome === 'logged_in') {
      if (!isAllowedHttpsUrl(session.page.url(), session.site.allowedDomains)) {
        await this.destroySession(sessionId);
        this.logAudit(
          'submit_2fa_code',
          session.siteId,
          'denied',
          'post-2fa url outside allowed domains',
        );
        return { status: 'failed', message: '認証後の遷移先が許可ドメイン外です' };
      }

      const stateJson = JSON.stringify(await session.context.storageState());
      this.core.sessionStates.save(session.credentialId, stateJson);
      session.state = 'logged_in';
      session.lastUsedAt = this.now();

      this.logAudit('submit_2fa_code', session.siteId, 'ok', '2fa verified');
      return {
        status: 'logged_in',
        sessionId: session.sessionId,
        siteId: session.siteId,
        account: session.account,
      };
    }

    return this.record2faFailure(session, '2fa verification failed or timed out');
  }

  private async record2faFailure(session: ManagedSession, reason: string): Promise<LoginResult> {
    session.failed2faAttempts += 1;
    if (session.failed2faAttempts >= MAX_2FA_FAILURES) {
      await this.destroySession(session.sessionId);
      this.logAudit(
        'submit_2fa_code',
        session.siteId,
        'error',
        `${reason}; max attempts reached, session closed`,
      );
      return {
        status: 'failed',
        message: '2 段階認証に 3 回失敗したためセッションを終了しました',
      };
    }

    this.logAudit(
      'submit_2fa_code',
      session.siteId,
      'error',
      `${reason} (attempt ${session.failed2faAttempts}/${MAX_2FA_FAILURES})`,
    );
    return {
      status: 'failed',
      message: '2 段階認証に失敗しました',
    };
  }

  async fetchPage(sessionId: string, url: string): Promise<FetchPageResult> {
    const session = await this.getActiveSession(sessionId);
    if (!session) {
      throw new Error('セッションが見つからないか期限切れです');
    }
    if (session.state !== 'logged_in') {
      throw new Error('ログイン済みのセッションではありません');
    }

    session.lastUsedAt = this.now();

    if (!isAllowedHttpsUrl(url, session.site.allowedDomains)) {
      this.logAudit('fetch_page', session.siteId, 'denied', safeHostAndPath(url));
      throw new Error('許可されていない URL です');
    }

    const page = await session.context.newPage();
    try {
      try {
        await page.goto(url, {
          waitUntil: 'domcontentloaded',
          timeout: this.navigationTimeoutMs,
        });
      } catch {
        this.logAudit('fetch_page', session.siteId, 'error', safeHostAndPath(url));
        throw new Error('ページを開けませんでした');
      }

      const finalUrl = page.url();
      if (!isAllowedHttpsUrl(finalUrl, session.site.allowedDomains)) {
        this.logAudit('fetch_page', session.siteId, 'denied', safeHostAndPath(finalUrl));
        throw new Error('リダイレクト先が許可ドメイン外です');
      }

      const rawTitle = await page.title();
      const rawText = await page.evaluate(() => document.body?.innerText ?? '');

      const redactedUrl = redactSecrets(finalUrl, session.secrets);
      const redactedTitle = redactSecrets(rawTitle, session.secrets);
      const redactedText = redactSecrets(rawText, session.secrets);
      const truncated = redactedText.length > MAX_FETCH_TEXT_LENGTH;
      const text = truncated ? redactedText.slice(0, MAX_FETCH_TEXT_LENGTH) : redactedText;

      session.lastUsedAt = this.now();
      this.logAudit('fetch_page', session.siteId, 'ok', safeHostAndPath(finalUrl));

      return {
        url: redactedUrl,
        title: redactedTitle,
        text,
        truncated,
      };
    } finally {
      try {
        await page.close();
      } catch {
        // Ignore close errors
      }
    }
  }

  async closeSession(sessionId: string): Promise<boolean> {
    return this.destroySession(sessionId);
  }

  async closeAll(): Promise<void> {
    if (this.sweepTimer !== null) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = null;
    }

    const ids = [...this.sessions.keys()];
    for (const id of ids) {
      await this.destroySession(id);
    }

    if (this.browserPromise) {
      const promise = this.browserPromise;
      this.browserPromise = null;
      try {
        const browser = await promise;
        await browser.close();
      } catch {
        // Ignore browser close errors
      }
    }
  }
}
