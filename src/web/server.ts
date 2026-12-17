import crypto from 'node:crypto';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { ZodError } from 'zod';
import { assertSafePlaywrightEnv } from '../browser/debugGuard.js';
import {
  SessionManager,
  type ContextFactory,
  type LoginResult,
} from '../browser/sessionManager.js';
import {
  auditActorSchema,
  mergeAuthFlowInput,
  twoFactorTypeSchema,
  usagePolicySchema,
  type AuditActor,
  type Core,
  type LoginConfig,
  type Site,
} from '../core/index.js';
import { validateTotpSecret } from '../twofactor/totp.js';
import { STYLE_CSS } from './style.js';
import {
  renderAuditPage,
  renderCredentialFormPage,
  renderErrorPage,
  renderMailPage,
  renderSiteDetailPage,
  renderSiteFormPage,
  renderSiteListPage,
  renderUnauthorizedPage,
  type SiteFormValues,
  type SiteListRow,
  type TwoFactorFormValues,
} from './views.js';

export interface WebServerOptions {
  core: Core;
  port?: number;
  now?: () => number;
  contextFactory?: ContextFactory;
  sessionIdleTimeoutMs?: number;
}

export interface RunningWebServer {
  port: number;
  url: string;
  authUrl: string;
  token: string;
  close(): Promise<void>;
}

interface ActiveLoginTest {
  manager: SessionManager;
  siteId: number;
  sessionId: string;
}

interface WebSession {
  sessionId: string;
  csrfToken: string;
  lastUsedAt: number;
  activeLoginTest: ActiveLoginTest | null;
}

const SESSION_COOKIE_NAME = 'pass_pass_session';
const DEFAULT_WEB_PORT = 4780;
const DEFAULT_SESSION_IDLE_MS = 30 * 60 * 1000;
const MAX_BODY_BYTES = 1024 * 1024;

function timingSafeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function setSecurityHeaders(res: ServerResponse): void {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'",
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
}

function sendHtml(res: ServerResponse, statusCode: number, body: string): void {
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.end(body);
}

function sendRedirect(res: ServerResponse, statusCode: 302 | 303, location: string): void {
  res.statusCode = statusCode;
  res.setHeader('Location', location);
  res.end();
}

function parseCookies(header: string | undefined): Map<string, string> {
  const map = new Map<string, string>();
  if (!header) {
    return map;
  }
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) {
      continue;
    }
    const name = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (name.length > 0) {
      map.set(name, val);
    }
  }
  return map;
}

async function readFormBody(req: IncomingMessage): Promise<URLSearchParams> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : (chunk as Buffer);
    totalBytes += buf.length;
    if (totalBytes > MAX_BODY_BYTES) {
      throw new Error('リクエストボディが大きすぎます');
    }
    chunks.push(buf);
  }

  return new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
}

function formatValidationError(err: unknown): string {
  if (err instanceof ZodError) {
    return err.issues
      .map((issue) => {
        const pathStr = issue.path.length > 0 ? issue.path.join('.') : 'input';
        return `${pathStr}: ${issue.message}`;
      })
      .join('; ');
  }
  if (err instanceof Error) {
    return err.message;
  }
  return '入力内容が不正です';
}

function parsePositiveId(raw: string): number | null {
  if (!/^\d+$/.test(raw)) {
    return null;
  }
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function extractSiteFormValues(form: URLSearchParams): SiteFormValues {
  return {
    name: form.get('name') ?? '',
    loginUrl: form.get('loginUrl') ?? '',
    allowedDomainsText: form.get('allowedDomains') ?? '',
    usernameSelector: form.get('usernameSelector') ?? '',
    passwordSelector: form.get('passwordSelector') ?? '',
    submitSelector: form.get('submitSelector') ?? '',
    successSelector: form.get('successSelector') ?? '',
    successUrlPattern: form.get('successUrlPattern') ?? '',
    twoFactorSelector: form.get('twoFactorSelector') ?? '',
    usagePolicy: form.get('usagePolicy') ?? 'normal',
  };
}

function siteToFormValues(site: Site): SiteFormValues {
  return {
    name: site.name,
    loginUrl: site.loginUrl,
    allowedDomainsText: site.allowedDomains.join('\n'),
    usernameSelector: site.loginConfig.usernameSelector,
    passwordSelector: site.loginConfig.passwordSelector,
    submitSelector: site.loginConfig.submitSelector,
    successSelector: site.loginConfig.successSelector ?? '',
    successUrlPattern: site.loginConfig.successUrlPattern ?? '',
    twoFactorSelector: site.loginConfig.twoFactorSelector ?? '',
    usagePolicy: site.usagePolicy,
  };
}

function parseAllowedDomainsText(raw: string): string[] {
  return raw
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function buildLoginConfig(values: SiteFormValues): LoginConfig {
  return {
    usernameSelector: values.usernameSelector.trim(),
    passwordSelector: values.passwordSelector.trim(),
    submitSelector: values.submitSelector.trim(),
    ...(values.successSelector.trim().length > 0
      ? { successSelector: values.successSelector.trim() }
      : {}),
    ...(values.successUrlPattern.trim().length > 0
      ? { successUrlPattern: values.successUrlPattern.trim() }
      : {}),
    ...(values.twoFactorSelector.trim().length > 0
      ? { twoFactorSelector: values.twoFactorSelector.trim() }
      : {}),
  };
}

async function closeActiveLoginTest(session: WebSession): Promise<void> {
  if (!session.activeLoginTest) {
    return;
  }
  const active = session.activeLoginTest;
  session.activeLoginTest = null;
  try {
    await active.manager.closeAll();
  } catch {
    // Ignore close errors
  }
}

export async function createWebServer(options: WebServerOptions): Promise<RunningWebServer> {
  const { core, contextFactory } = options;
  const now = options.now ?? (() => Date.now());
  const sessionIdleMs = options.sessionIdleTimeoutMs ?? DEFAULT_SESSION_IDLE_MS;
  const listenPort = options.port ?? DEFAULT_WEB_PORT;

  let pendingAuthToken: string | null = crypto.randomBytes(32).toString('hex');
  const initialToken = pendingAuthToken;
  const sessions = new Map<string, WebSession>();
  let boundPort = listenPort;

  const isAllowedHost = (hostHeader: string | undefined): boolean => {
    if (!hostHeader) {
      return false;
    }
    const lower = hostHeader.toLowerCase();
    return lower === `127.0.0.1:${boundPort}` || lower === `localhost:${boundPort}`;
  };

  const isAllowedOrigin = (originHeader: string | undefined): boolean => {
    if (originHeader === undefined) {
      return true;
    }
    const lower = originHeader.toLowerCase();
    return lower === `http://127.0.0.1:${boundPort}` || lower === `http://localhost:${boundPort}`;
  };

  const getAuthenticatedSession = async (req: IncomingMessage): Promise<WebSession | null> => {
    const cookies = parseCookies(req.headers.cookie);
    const sid = cookies.get(SESSION_COOKIE_NAME);
    if (!sid) {
      return null;
    }
    const session = sessions.get(sid);
    if (!session) {
      return null;
    }
    const current = now();
    if (current - session.lastUsedAt > sessionIdleMs) {
      sessions.delete(sid);
      await closeActiveLoginTest(session);
      return null;
    }
    session.lastUsedAt = current;
    return session;
  };

  const renderDetailForSite = (
    site: Site,
    session: WebSession,
    extra: Partial<Parameters<typeof renderSiteDetailPage>[0]> = {},
  ): string => {
    return renderSiteDetailPage({
      site,
      aliases: core.aliases.listBySite(site.id),
      credentials: core.credentials.listBySite(site.id),
      authFlow: core.authFlows.get(site.id),
      mailAccounts: core.mailAccounts.list(),
      csrfToken: session.csrfToken,
      ...extra,
    });
  };

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    setSecurityHeaders(res);

    // DNS rebinding guard: Host header MUST be 127.0.0.1:<port> or localhost:<port>
    if (!isAllowedHost(req.headers.host)) {
      sendHtml(res, 400, renderErrorPage('400 Bad Request', '許可されていない Host ヘッダです。'));
      return;
    }

    const method = (req.method ?? 'GET').toUpperCase();
    const parsedUrl = new URL(req.url ?? '/', `http://127.0.0.1:${boundPort}`);
    const pathname = parsedUrl.pathname;

    // Static CSS (served without auth so 401 page is styled cleanly)
    if (method === 'GET' && pathname === '/static/style.css') {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'text/css; charset=utf-8');
      res.end(STYLE_CSS);
      return;
    }

    // One-time token authentication
    if (method === 'GET' && pathname === '/auth') {
      const providedToken = parsedUrl.searchParams.get('token');
      if (
        !pendingAuthToken ||
        !providedToken ||
        !timingSafeEqualString(providedToken, pendingAuthToken)
      ) {
        sendHtml(
          res,
          401,
          renderUnauthorizedPage('認証トークンが無効または使用済みです。pass-pass web を起動し直してください。'),
        );
        return;
      }

      // Consume one-time token immediately
      pendingAuthToken = null;

      const sessionId = crypto.randomBytes(32).toString('hex');
      const csrfToken = crypto.randomBytes(32).toString('hex');
      sessions.set(sessionId, {
        sessionId,
        csrfToken,
        lastUsedAt: now(),
        activeLoginTest: null,
      });

      res.setHeader(
        'Set-Cookie',
        `${SESSION_COOKIE_NAME}=${sessionId}; HttpOnly; SameSite=Strict; Path=/`,
      );
      sendRedirect(res, 302, '/');
      return;
    }

    // Session verification for all remaining routes
    const session = await getAuthenticatedSession(req);
    if (!session) {
      sendHtml(res, 401, renderUnauthorizedPage());
      return;
    }

    // CSRF & Origin verification for all POST requests
    let form: URLSearchParams | null = null;
    if (method === 'POST') {
      if (!isAllowedOrigin(req.headers.origin)) {
        sendHtml(res, 403, renderErrorPage('403 Forbidden', 'Origin ヘッダが一致しません。'));
        return;
      }
      try {
        form = await readFormBody(req);
      } catch (err) {
        sendHtml(res, 400, renderErrorPage('400 Bad Request', formatValidationError(err)));
        return;
      }
      const submittedCsrf = form.get('_csrf');
      if (!submittedCsrf || !timingSafeEqualString(submittedCsrf, session.csrfToken)) {
        sendHtml(res, 403, renderErrorPage('403 Forbidden', 'CSRF トークンが不正です。'));
        return;
      }
    }

    // GET / — site list
    if (method === 'GET' && pathname === '/') {
      const showDisabled = parsedUrl.searchParams.get('show_disabled') !== '0';
      const sites = core.sites.list({ includeDisabled: showDisabled });
      const rows: SiteListRow[] = sites.map((site) => ({
        site,
        aliases: core.aliases.listBySite(site.id).map((a) => a.alias),
        twoFactorType: core.authFlows.get(site.id).twoFactorType,
      }));
      sendHtml(res, 200, renderSiteListPage(rows, showDisabled, session.csrfToken));
      return;
    }

    // GET /sites/new
    if (method === 'GET' && pathname === '/sites/new') {
      sendHtml(
        res,
        200,
        renderSiteFormPage({
          mode: 'create',
          values: {
            name: '',
            loginUrl: '',
            allowedDomainsText: '',
            usernameSelector: '',
            passwordSelector: '',
            submitSelector: '',
            successSelector: '',
            successUrlPattern: '',
            twoFactorSelector: '',
            usagePolicy: 'normal',
          },
          csrfToken: session.csrfToken,
        }),
      );
      return;
    }

    // POST /sites/new
    if (method === 'POST' && pathname === '/sites/new' && form) {
      const values = extractSiteFormValues(form);
      try {
        const usagePolicy = usagePolicySchema.parse(values.usagePolicy);
        const created = core.sites.create({
          name: values.name.trim(),
          loginUrl: values.loginUrl.trim(),
          allowedDomains: parseAllowedDomainsText(values.allowedDomainsText),
          loginConfig: buildLoginConfig(values),
          usagePolicy,
        });
        core.audit.log({
          actor: 'admin',
          action: 'site.add',
          siteId: created.id,
          result: 'ok',
          detail: `created site "${created.name}"`,
        });
        sendRedirect(res, 303, `/sites/${created.id}`);
      } catch (err) {
        sendHtml(
          res,
          400,
          renderSiteFormPage({
            mode: 'create',
            values,
            error: formatValidationError(err),
            csrfToken: session.csrfToken,
          }),
        );
      }
      return;
    }

    // Routes matching /sites/:id...
    const siteDetailMatch = /^\/sites\/(\d+)$/.exec(pathname);
    if (siteDetailMatch && method === 'GET') {
      const siteId = parsePositiveId(siteDetailMatch[1] ?? '');
      const site = siteId !== null ? core.sites.get(siteId) : null;
      if (!site) {
        sendHtml(res, 404, renderErrorPage('404 Not Found', 'サイトが見つかりません。'));
        return;
      }
      sendHtml(res, 200, renderDetailForSite(site, session));
      return;
    }

    const siteEditMatch = /^\/sites\/(\d+)\/edit$/.exec(pathname);
    if (siteEditMatch) {
      const siteId = parsePositiveId(siteEditMatch[1] ?? '');
      const site = siteId !== null ? core.sites.get(siteId) : null;
      if (!site) {
        sendHtml(res, 404, renderErrorPage('404 Not Found', 'サイトが見つかりません。'));
        return;
      }

      if (method === 'GET') {
        sendHtml(
          res,
          200,
          renderSiteFormPage({
            mode: 'edit',
            siteId: site.id,
            values: siteToFormValues(site),
            csrfToken: session.csrfToken,
          }),
        );
        return;
      }

      if (method === 'POST' && form) {
        const values = extractSiteFormValues(form);
        try {
          const usagePolicy = usagePolicySchema.parse(values.usagePolicy);
          const updated = core.sites.update(site.id, {
            name: values.name.trim(),
            loginUrl: values.loginUrl.trim(),
            allowedDomains: parseAllowedDomainsText(values.allowedDomainsText),
            loginConfig: buildLoginConfig(values),
            usagePolicy,
          });
          core.audit.log({
            actor: 'admin',
            action: 'site.update',
            siteId: updated.id,
            result: 'ok',
            detail: `updated site "${updated.name}"`,
          });
          sendRedirect(res, 303, `/sites/${updated.id}`);
        } catch (err) {
          sendHtml(
            res,
            400,
            renderSiteFormPage({
              mode: 'edit',
              siteId: site.id,
              values,
              error: formatValidationError(err),
              csrfToken: session.csrfToken,
            }),
          );
        }
        return;
      }
    }

    // POST /sites/:id/toggle
    const siteToggleMatch = /^\/sites\/(\d+)\/toggle$/.exec(pathname);
    if (siteToggleMatch && method === 'POST' && form) {
      const siteId = parsePositiveId(siteToggleMatch[1] ?? '');
      const site = siteId !== null ? core.sites.get(siteId) : null;
      if (!site) {
        sendHtml(res, 404, renderErrorPage('404 Not Found', 'サイトが見つかりません。'));
        return;
      }
      const nextEnabled = !site.enabled;
      const updated = core.sites.setEnabled(site.id, nextEnabled);
      core.audit.log({
        actor: 'admin',
        action: nextEnabled ? 'site.enable' : 'site.disable',
        siteId: updated.id,
        result: 'ok',
        detail: `${nextEnabled ? 'enabled' : 'disabled'} site "${updated.name}"`,
      });
      const rawReturn = form.get('returnTo') ?? '';
      const safeReturn =
        rawReturn === '/' ||
        rawReturn === '/?show_disabled=0' ||
        rawReturn === '/?show_disabled=1' ||
        rawReturn === `/sites/${site.id}`
          ? rawReturn
          : `/sites/${site.id}`;
      sendRedirect(res, 303, safeReturn);
      return;
    }

    // POST /sites/:id/aliases
    const aliasAddMatch = /^\/sites\/(\d+)\/aliases$/.exec(pathname);
    if (aliasAddMatch && method === 'POST' && form) {
      const siteId = parsePositiveId(aliasAddMatch[1] ?? '');
      const site = siteId !== null ? core.sites.get(siteId) : null;
      if (!site) {
        sendHtml(res, 404, renderErrorPage('404 Not Found', 'サイトが見つかりません。'));
        return;
      }

      const alias = (form.get('alias') ?? '').trim();
      const force = form.get('force') === '1';

      if (alias.length === 0) {
        sendHtml(
          res,
          400,
          renderDetailForSite(site, session, {
            aliasError: '別名を入力してください。',
            aliasInput: alias,
          }),
        );
        return;
      }

      const conflicts = core.aliases.findConflicts(alias, site.id);
      if (conflicts.length > 0 && !force) {
        sendHtml(
          res,
          409,
          renderDetailForSite(site, session, {
            aliasInput: alias,
            aliasConflicts: conflicts,
          }),
        );
        return;
      }

      try {
        const added = core.aliases.add(site.id, alias);
        core.audit.log({
          actor: 'admin',
          action: 'alias.add',
          siteId: site.id,
          result: 'ok',
          detail:
            force && conflicts.length > 0
              ? `added alias "${added.alias}" (forced)`
              : `added alias "${added.alias}"`,
        });
        sendRedirect(res, 303, `/sites/${site.id}`);
      } catch (err) {
        sendHtml(
          res,
          400,
          renderDetailForSite(site, session, {
            aliasInput: alias,
            aliasError: formatValidationError(err),
          }),
        );
      }
      return;
    }

    // POST /sites/:id/aliases/remove
    const aliasRemoveMatch = /^\/sites\/(\d+)\/aliases\/remove$/.exec(pathname);
    if (aliasRemoveMatch && method === 'POST' && form) {
      const siteId = parsePositiveId(aliasRemoveMatch[1] ?? '');
      const site = siteId !== null ? core.sites.get(siteId) : null;
      if (!site) {
        sendHtml(res, 404, renderErrorPage('404 Not Found', 'サイトが見つかりません。'));
        return;
      }
      const alias = form.get('alias') ?? '';
      if (core.aliases.remove(site.id, alias)) {
        core.audit.log({
          actor: 'admin',
          action: 'alias.remove',
          siteId: site.id,
          result: 'ok',
          detail: `removed alias "${alias}"`,
        });
      }
      sendRedirect(res, 303, `/sites/${site.id}`);
      return;
    }

    // GET/POST /sites/:id/credentials/new
    const credNewMatch = /^\/sites\/(\d+)\/credentials\/new$/.exec(pathname);
    if (credNewMatch) {
      const siteId = parsePositiveId(credNewMatch[1] ?? '');
      const site = siteId !== null ? core.sites.get(siteId) : null;
      if (!site) {
        sendHtml(res, 404, renderErrorPage('404 Not Found', 'サイトが見つかりません。'));
        return;
      }

      if (method === 'GET') {
        const requestedLabel = parsedUrl.searchParams.get('label') ?? 'default';
        const existingCred = core.credentials
          .listBySite(site.id)
          .find((c) => c.label === requestedLabel);
        sendHtml(
          res,
          200,
          renderCredentialFormPage({
            site,
            labelValue: requestedLabel,
            usernameValue: existingCred?.username ?? '',
            csrfToken: session.csrfToken,
          }),
        );
        return;
      }

      if (method === 'POST' && form) {
        const label = (form.get('label') ?? 'default').trim() || 'default';
        const username = (form.get('username') ?? '').trim();
        const password = form.get('password') ?? '';
        const passwordConfirm = form.get('passwordConfirm') ?? '';
        const totpSecret = (form.get('totpSecret') ?? '').trim();

        try {
          if (username.length === 0) {
            throw new Error('ユーザー ID を入力してください');
          }
          if (password.length === 0) {
            throw new Error('パスワードを入力してください');
          }
          if (password !== passwordConfirm) {
            throw new Error('パスワードと確認用パスワードが一致しません');
          }
          if (totpSecret.length > 0) {
            validateTotpSecret(totpSecret);
          }

          const saved = core.credentials.set({
            siteId: site.id,
            label,
            username,
            password,
            ...(totpSecret.length > 0 ? { totpSecret } : {}),
          });

          core.audit.log({
            actor: 'admin',
            action: 'credential.set',
            siteId: site.id,
            result: 'ok',
            detail: `saved credential ${saved.id} (label "${saved.label}", totp=${saved.hasTotp ? 'yes' : 'no'})`,
          });

          sendRedirect(res, 303, `/sites/${site.id}`);
        } catch (err) {
          // エラー再表示時もパスワードと TOTP シードは絶対に画面へ入れ直さない
          sendHtml(
            res,
            400,
            renderCredentialFormPage({
              site,
              labelValue: label,
              usernameValue: username,
              error: formatValidationError(err),
              csrfToken: session.csrfToken,
            }),
          );
        }
        return;
      }
    }

    // POST /sites/:id/credentials/:credId/toggle
    const credToggleMatch = /^\/sites\/(\d+)\/credentials\/(\d+)\/toggle$/.exec(pathname);
    if (credToggleMatch && method === 'POST') {
      const siteId = parsePositiveId(credToggleMatch[1] ?? '');
      const credId = parsePositiveId(credToggleMatch[2] ?? '');
      const site = siteId !== null ? core.sites.get(siteId) : null;
      if (!site || credId === null) {
        sendHtml(res, 404, renderErrorPage('404 Not Found', '対象のサイトまたは認証情報が見つかりません。'));
        return;
      }
      const cred = core.credentials.listBySite(site.id).find((c) => c.id === credId);
      if (!cred) {
        sendHtml(res, 404, renderErrorPage('404 Not Found', '認証情報が見つかりません。'));
        return;
      }
      const nextEnabled = !cred.enabled;
      const updated = core.credentials.setEnabled(cred.id, nextEnabled);
      core.audit.log({
        actor: 'admin',
        action: nextEnabled ? 'credential.enable' : 'credential.disable',
        siteId: site.id,
        result: 'ok',
        detail: `${nextEnabled ? 'enabled' : 'disabled'} credential ${updated.id} (label "${updated.label}")`,
      });
      sendRedirect(res, 303, `/sites/${site.id}`);
      return;
    }

    // POST /sites/:id/twofactor
    const twoFactorMatch = /^\/sites\/(\d+)\/twofactor$/.exec(pathname);
    if (twoFactorMatch && method === 'POST' && form) {
      const siteId = parsePositiveId(twoFactorMatch[1] ?? '');
      const site = siteId !== null ? core.sites.get(siteId) : null;
      if (!site) {
        sendHtml(res, 404, renderErrorPage('404 Not Found', 'サイトが見つかりません。'));
        return;
      }

      const tfValues: TwoFactorFormValues = {
        twoFactorType: form.get('twoFactorType') ?? 'none',
        codeInputSelector: (form.get('codeInputSelector') ?? '').trim(),
        codeSubmitSelector: (form.get('codeSubmitSelector') ?? '').trim(),
        mailAccount: (form.get('mailAccount') ?? '').trim(),
        mailSender: (form.get('mailSender') ?? '').trim(),
        mailSubjectPattern: (form.get('mailSubjectPattern') ?? '').trim(),
        codeRegex: (form.get('codeRegex') ?? '').trim(),
        codeTtlSeconds: (form.get('codeTtlSeconds') ?? '').trim(),
        rememberDevice: form.get('rememberDevice') === '1',
        rememberDeviceSelector: (form.get('rememberDeviceSelector') ?? '').trim(),
      };

      try {
        const existing = core.authFlows.get(site.id);
        const twoFactorType = twoFactorTypeSchema.parse(tfValues.twoFactorType);

        if (tfValues.mailAccount.length > 0) {
          const mailExists = core.mailAccounts
            .list()
            .some((m) => m.name === tfValues.mailAccount);
          if (!mailExists) {
            throw new Error(`メールアカウントが見つかりません: ${tfValues.mailAccount}`);
          }
        }

        let codeTtlSeconds: number | undefined;
        if (tfValues.codeTtlSeconds.length > 0) {
          const parsedTtl = parsePositiveId(tfValues.codeTtlSeconds);
          if (parsedTtl === null) {
            throw new Error('codeTtlSeconds は正の整数で指定してください');
          }
          codeTtlSeconds = parsedTtl;
        }

        const merged = mergeAuthFlowInput(existing, {
          twoFactorType,
          ...(tfValues.codeInputSelector.length > 0
            ? { codeInputSelector: tfValues.codeInputSelector }
            : {}),
          ...(tfValues.codeSubmitSelector.length > 0
            ? { codeSubmitSelector: tfValues.codeSubmitSelector }
            : {}),
          ...(tfValues.mailAccount.length > 0 ? { mailAccount: tfValues.mailAccount } : {}),
          ...(tfValues.mailSender.length > 0 ? { mailSender: tfValues.mailSender } : {}),
          ...(tfValues.mailSubjectPattern.length > 0
            ? { mailSubjectPattern: tfValues.mailSubjectPattern }
            : {}),
          ...(tfValues.codeRegex.length > 0 ? { codeRegex: tfValues.codeRegex } : {}),
          ...(codeTtlSeconds !== undefined ? { codeTtlSeconds } : {}),
          rememberDevice: tfValues.rememberDevice,
          rememberDeviceSelector: tfValues.rememberDevice
            ? tfValues.rememberDeviceSelector.length > 0
              ? tfValues.rememberDeviceSelector
              : existing.rememberDeviceSelector
            : null,
        });

        const saved = core.authFlows.upsert(merged);
        core.audit.log({
          actor: 'admin',
          action: 'twofactor.set',
          siteId: site.id,
          result: 'ok',
          detail: `updated two-factor flow (type "${saved.twoFactorType}")`,
        });
        sendRedirect(res, 303, `/sites/${site.id}`);
      } catch (err) {
        sendHtml(
          res,
          400,
          renderDetailForSite(site, session, {
            twoFactorValues: tfValues,
            twoFactorError: formatValidationError(err),
          }),
        );
      }
      return;
    }

    // POST /sites/:id/login-test
    const loginTestMatch = /^\/sites\/(\d+)\/login-test$/.exec(pathname);
    if (loginTestMatch && method === 'POST' && form) {
      const siteId = parsePositiveId(loginTestMatch[1] ?? '');
      const site = siteId !== null ? core.sites.get(siteId) : null;
      if (!site) {
        sendHtml(res, 404, renderErrorPage('404 Not Found', 'サイトが見つかりません。'));
        return;
      }

      try {
        assertSafePlaywrightEnv();
      } catch (err) {
        sendHtml(
          res,
          400,
          renderDetailForSite(site, session, {
            loginTestError: formatValidationError(err),
          }),
        );
        return;
      }

      await closeActiveLoginTest(session);

      const label = (form.get('label') ?? '').trim();
      const headful = form.get('headful') === '1';

      const manager = new SessionManager(core, {
        contextFactory,
        headful,
        auditActor: 'admin',
        loginAction: 'login_test',
      });

      let result: LoginResult;
      try {
        result = await manager.login({
          siteId: site.id,
          ...(label.length > 0 ? { account: label } : {}),
        });
      } catch (err) {
        await manager.closeAll();
        sendHtml(
          res,
          500,
          renderDetailForSite(site, session, {
            loginTestError: formatValidationError(err),
          }),
        );
        return;
      }

      if (result.status === '2fa_required') {
        session.activeLoginTest = {
          manager,
          siteId: site.id,
          sessionId: result.sessionId,
        };
        sendHtml(
          res,
          200,
          renderDetailForSite(site, session, {
            loginTestResult: result,
            loginTest2faSessionId: result.sessionId,
          }),
        );
        return;
      }

      await manager.closeAll();
      sendHtml(
        res,
        200,
        renderDetailForSite(site, session, {
          loginTestResult: result,
        }),
      );
      return;
    }

    // POST /sites/:id/login-test/2fa
    const loginTest2faMatch = /^\/sites\/(\d+)\/login-test\/2fa$/.exec(pathname);
    if (loginTest2faMatch && method === 'POST' && form) {
      const siteId = parsePositiveId(loginTest2faMatch[1] ?? '');
      const site = siteId !== null ? core.sites.get(siteId) : null;
      if (!site) {
        sendHtml(res, 404, renderErrorPage('404 Not Found', 'サイトが見つかりません。'));
        return;
      }

      const submittedSessionId = form.get('sessionId') ?? '';
      const code = (form.get('code') ?? '').trim();
      const active = session.activeLoginTest;

      if (!active || active.siteId !== site.id || active.sessionId !== submittedSessionId) {
        sendHtml(
          res,
          400,
          renderDetailForSite(site, session, {
            loginTestError: '有効な 2 段階認証待ちのログインテストセッションがありません。',
          }),
        );
        return;
      }

      try {
        const result = await active.manager.submit2faCode(active.sessionId, code);
        await closeActiveLoginTest(session);
        sendHtml(
          res,
          200,
          renderDetailForSite(site, session, {
            loginTestResult: result,
          }),
        );
      } catch (err) {
        await closeActiveLoginTest(session);
        sendHtml(
          res,
          400,
          renderDetailForSite(site, session, {
            loginTestError: formatValidationError(err),
          }),
        );
      }
      return;
    }

    // GET /mail
    if (method === 'GET' && pathname === '/mail') {
      sendHtml(
        res,
        200,
        renderMailPage({
          accounts: core.mailAccounts.list(),
          csrfToken: session.csrfToken,
        }),
      );
      return;
    }

    // POST /mail/remove
    if (method === 'POST' && pathname === '/mail/remove' && form) {
      const name = (form.get('name') ?? '').trim();
      if (name.length > 0 && core.mailAccounts.remove(name)) {
        core.audit.log({
          actor: 'admin',
          action: 'mail.remove',
          result: 'ok',
          detail: `removed mail account "${name}"`,
        });
      }
      sendRedirect(res, 303, '/mail');
      return;
    }

    // GET /audit
    if (method === 'GET' && pathname === '/audit') {
      const rawActor = (parsedUrl.searchParams.get('actor') ?? '').trim();
      const rawAction = (parsedUrl.searchParams.get('action') ?? '').trim();
      const rawSiteId = (parsedUrl.searchParams.get('site_id') ?? '').trim();

      const actor: AuditActor | undefined =
        rawActor === 'ai' || rawActor === 'admin' ? auditActorSchema.parse(rawActor) : undefined;
      const siteId = rawSiteId.length > 0 ? (parsePositiveId(rawSiteId) ?? undefined) : undefined;

      const entries = core.audit.query({
        limit: 100,
        ...(actor !== undefined ? { actor } : {}),
        ...(rawAction.length > 0 ? { action: rawAction } : {}),
        ...(siteId !== undefined ? { siteId } : {}),
      });
      const sites = core.sites.list({ includeDisabled: true });

      sendHtml(
        res,
        200,
        renderAuditPage({
          entries,
          sites,
          filter: {
            actor: actor ?? '',
            action: rawAction,
            siteId: siteId !== undefined ? String(siteId) : '',
          },
        }),
      );
      return;
    }

    sendHtml(res, 404, renderErrorPage('404 Not Found', 'ページが見つかりません。'));
  };

  const server = http.createServer((req, res) => {
    void handleRequest(req, res).catch(() => {
      if (!res.headersSent) {
        setSecurityHeaders(res);
        sendHtml(
          res,
          500,
          renderErrorPage('500 Internal Server Error', 'サーバー内部でエラーが発生しました。'),
        );
      } else {
        res.end();
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(listenPort, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });

  const address = server.address() as AddressInfo | null;
  if (!address || typeof address.port !== 'number') {
    server.close();
    throw new Error('Failed to bind local web server');
  }

  boundPort = address.port;
  const baseUrl = `http://127.0.0.1:${boundPort}`;
  const authUrl = `${baseUrl}/auth?token=${initialToken}`;

  return {
    port: boundPort,
    url: baseUrl,
    authUrl,
    token: initialToken,
    async close(): Promise<void> {
      for (const session of sessions.values()) {
        await closeActiveLoginTest(session);
      }
      sessions.clear();
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
    },
  };
}
