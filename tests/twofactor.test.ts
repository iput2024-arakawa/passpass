import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { chromium, type Browser, type BrowserContext, type Route } from 'playwright';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SessionManager, type ContextFactory } from '../src/browser/sessionManager.js';
import { MASTER_KEY_ENV_VAR, openCore, type Core, type LoginConfig } from '../src/core/index.js';
import { createServer } from '../src/mcp/server.js';
import { GmailReader, type FetchFn } from '../src/twofactor/mail/gmail.js';
import {
  GMAIL_READONLY_SCOPE,
  buildGmailAuthUrl,
  exchangeGmailAuthCode,
  generatePkceAndState,
  parseOAuthCallback,
} from '../src/twofactor/mail/gmailOAuth.js';
import type { MailCodeQuery, MailReader } from '../src/twofactor/mail/types.js';
import { generateTotp, validateTotpSecret } from '../src/twofactor/totp.js';

type StorageStateParam = NonNullable<Parameters<Browser['newContext']>[0]>['storageState'];

const BASE_LOGIN_CONFIG: LoginConfig = {
  usernameSelector: '#username',
  passwordSelector: '#password',
  submitSelector: '#login-btn',
  successSelector: '#dashboard',
  twoFactorSelector: '#otp-form',
};

function encodeBase64Url(text: string): string {
  return Buffer.from(text, 'utf8').toString('base64url');
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('two-factor authentication (TOTP, GmailReader, fetch2faCode, OAuth)', () => {
  describe('TOTP (RFC 6238 & URI)', () => {
    // ASCII "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    const rfc6238Sha1Base32 = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    it('matches RFC 6238 SHA1 test vector at T = 59s (287082)', () => {
      const code = generateTotp(rfc6238Sha1Base32, 59_000);
      expect(code).toBe('287082');
      expect(generateTotp(rfc6238Sha1Base32, new Date(59_000))).toBe('287082');
    });

    it('parses otpauth://totp URI including digits, algorithm, and period', () => {
      const uri8 = `otpauth://totp/Example:alice@example.com?secret=${rfc6238Sha1Base32}&issuer=Example&algorithm=SHA1&digits=8&period=30`;
      expect(generateTotp(uri8, 59_000)).toBe('94287082');

      const uri6 = `otpauth://totp/Example:alice@example.com?secret=${rfc6238Sha1Base32}`;
      expect(generateTotp(uri6, 59_000)).toBe('287082');
    });

    it('rejects invalid secrets and HOTP URIs without leaking the raw secret', () => {
      const bad = 'INVALID-SECRET-VALUE-999!!!';
      try {
        validateTotpSecret(bad);
        expect.unreachable('should have thrown');
      } catch (err) {
        expect((err as Error).message).not.toContain(bad);
      }

      const hotpUri = `otpauth://hotp/Example:alice?secret=${rfc6238Sha1Base32}&counter=1`;
      expect(() => validateTotpSecret(hotpUri)).toThrow();
      expect(() => validateTotpSecret('')).toThrow();
    });
  });

  describe('GmailReader', () => {
    let tmpDir: string;
    let originalHomeEnv: string | undefined;
    let originalMasterKey: string | undefined;
    let core: Core;

    beforeEach(async () => {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pass-pass-gmail-test-'));
      originalHomeEnv = process.env.PASS_PASS_HOME;
      originalMasterKey = process.env[MASTER_KEY_ENV_VAR];
      process.env.PASS_PASS_HOME = path.join(tmpDir, 'home');
      process.env[MASTER_KEY_ENV_VAR] = crypto.randomBytes(32).toString('base64');
      core = await openCore();
    });

    afterEach(() => {
      core.close();
      if (originalHomeEnv === undefined) {
        delete process.env.PASS_PASS_HOME;
      } else {
        process.env.PASS_PASS_HOME = originalHomeEnv;
      }
      if (originalMasterKey === undefined) {
        delete process.env[MASTER_KEY_ENV_VAR];
      } else {
        process.env[MASTER_KEY_ENV_VAR] = originalMasterKey;
      }
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    it('encrypts mail_accounts secrets in DB and never returns them in list()', () => {
      const secret = 'oauth-client-secret-xyz';
      const refresh = 'oauth-refresh-token-abc';

      const saved = core.mailAccounts.upsertGmail({
        name: 'main',
        clientId: 'client-id-1',
        clientSecret: secret,
        refreshToken: refresh,
      });
      expect(saved.name).toBe('main');
      expect(saved.provider).toBe('gmail');

      const listed = core.mailAccounts.list();
      expect(JSON.stringify(listed)).not.toContain(secret);
      expect(JSON.stringify(listed)).not.toContain(refresh);

      const rawRow = core.db
        .prepare('SELECT client_secret_enc, refresh_token_enc FROM mail_accounts WHERE name = ?')
        .get('main') as { client_secret_enc: Uint8Array; refresh_token_enc: Uint8Array };
      expect(Buffer.from(rawRow.client_secret_enc).includes(Buffer.from(secret))).toBe(false);
      expect(Buffer.from(rawRow.refresh_token_enc).includes(Buffer.from(refresh))).toBe(false);

      const dec = core.mailAccounts.getDecrypted('main');
      expect(dec?.clientSecret).toBe(secret);
      expect(dec?.refreshToken).toBe(refresh);
    });

    it('filters by sender, time, subject, excludeMessageIds; supports capture groups, HTML fallback, and token refresh', async () => {
      core.mailAccounts.upsertGmail({
        name: 'work-gmail',
        clientId: 'cid',
        clientSecret: 'csec',
        refreshToken: 'rtok',
      });

      const baseTime = 1_700_000_000_000;
      let currentTime = baseTime;
      let tokenFetches = 0;
      let lastSearchUrl = '';

      const messages: Record<string, unknown> = {
        // Too old (< receivedAfter - 5s)
        msg_old: {
          id: 'msg_old',
          internalDate: String(baseTime - 10_000),
          payload: {
            mimeType: 'text/plain',
            headers: [{ name: 'Subject', value: 'Your Verification Code' }],
            body: { data: encodeBase64Url('Code: 111111') },
          },
        },
        // Wrong subject
        msg_wrong_subj: {
          id: 'msg_wrong_subj',
          internalDate: String(baseTime + 3_000),
          payload: {
            mimeType: 'text/plain',
            headers: [{ name: 'Subject', value: 'Newsletter' }],
            body: { data: encodeBase64Url('Code: 222222') },
          },
        },
        // Valid older message (HTML only)
        msg_html: {
          id: 'msg_html',
          internalDate: String(baseTime + 1_000),
          payload: {
            mimeType: 'multipart/alternative',
            headers: [{ name: 'Subject', value: 'Login VERIFICATION code' }],
            parts: [
              {
                mimeType: 'text/html',
                body: {
                  data: encodeBase64Url(
                    '<html><body><p>Your code is <strong>333444</strong>.</p></body></html>',
                  ),
                },
              },
            ],
          },
        },
        // Newest matching message (multipart with text/plain preferred over text/html)
        msg_newest: {
          id: 'msg_newest',
          internalDate: String(baseTime + 2_000),
          payload: {
            mimeType: 'multipart/alternative',
            headers: [{ name: 'Subject', value: 'Login verification code' }],
            parts: [
              {
                mimeType: 'text/plain',
                body: { data: encodeBase64Url('Your code is 555666.') },
              },
              {
                mimeType: 'text/html',
                body: { data: encodeBase64Url('<p>Your code is 999999.</p>') },
              },
            ],
          },
        },
      };

      const mockFetch: FetchFn = async (input) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        if (url === 'https://oauth2.googleapis.com/token') {
          tokenFetches += 1;
          return jsonResponse({ access_token: `tok-${tokenFetches}`, expires_in: 120 });
        }
        if (url.startsWith('https://gmail.googleapis.com/gmail/v1/users/me/messages?')) {
          lastSearchUrl = url;
          return jsonResponse({
            messages: [
              { id: 'msg_old' },
              { id: 'msg_wrong_subj' },
              { id: 'msg_html' },
              { id: 'msg_newest' },
            ],
          });
        }
        const match = /\/messages\/([^?]+)\?format=full/.exec(url);
        if (match) {
          const id = decodeURIComponent(match[1] ?? '');
          return jsonResponse(messages[id]);
        }
        return jsonResponse({ error: 'unexpected' }, 404);
      };

      const reader = new GmailReader(core.mailAccounts, {
        fetchFn: mockFetch,
        now: () => currentTime,
      });

      // 1. Picks newest matching message (msg_newest), uses capture group 1 and prefers text/plain
      const res1 = await reader.findCode({
        account: 'work-gmail',
        sender: 'no-reply@example.com',
        subjectContains: 'verification code',
        receivedAfter: new Date(baseTime),
        codeRegex: 'code is\\s+(\\d{6})',
        excludeMessageIds: [],
      });
      expect(res1).toEqual({ code: '555666', messageId: 'msg_newest' });
      expect(decodeURIComponent(lastSearchUrl)).toContain('from:no-reply@example.com');
      expect(decodeURIComponent(lastSearchUrl)).toContain(
        `after:${Math.floor(baseTime / 1000) - 60}`,
      );
      expect(tokenFetches).toBe(1);

      // 2. Excluding msg_newest falls back to msg_html (HTML tag stripping) and reuses cached token
      const res2 = await reader.findCode({
        account: 'work-gmail',
        sender: 'no-reply@example.com',
        subjectContains: 'verification code',
        receivedAfter: new Date(baseTime),
        codeRegex: 'code is\\s+(\\d{6})',
        excludeMessageIds: ['msg_newest'],
      });
      expect(res2).toEqual({ code: '333444', messageId: 'msg_html' });
      expect(tokenFetches).toBe(1);

      // 3. Advancing clock past refresh buffer triggers token refresh
      currentTime += 70_000;
      const res3 = await reader.findCode({
        account: 'work-gmail',
        sender: 'no-reply@example.com',
        subjectContains: 'verification code',
        receivedAfter: new Date(baseTime),
        codeRegex: 'code is\\s+(\\d{6})',
        excludeMessageIds: ['msg_newest', 'msg_html'],
      });
      expect(res3).toBeNull();
      expect(tokenFetches).toBe(2);
    });

    it('never leaks API error response body in exception messages', async () => {
      core.mailAccounts.upsertGmail({
        name: 'err-gmail',
        clientId: 'cid',
        clientSecret: 'csec',
        refreshToken: 'rtok',
      });

      const sensitiveApiError = 'SENSITIVE-ERROR-BODY-TOKEN-LEAK-12345';
      const mockFetch: FetchFn = async () =>
        new Response(sensitiveApiError, { status: 401 });

      const reader = new GmailReader(core.mailAccounts, { fetchFn: mockFetch });
      try {
        await reader.findCode({
          account: 'err-gmail',
          sender: 'a@example.com',
          receivedAfter: new Date(),
          codeRegex: '\\d{6}',
          excludeMessageIds: [],
        });
        expect.unreachable('should have thrown');
      } catch (err) {
        expect((err as Error).message).not.toContain(sensitiveApiError);
      }
    });
  });

  describe('Gmail OAuth helpers (no browser opened)', () => {
    it('builds auth URL with PKCE, offline access, consent prompt, and readonly scope', () => {
      const { codeChallenge, state } = generatePkceAndState();
      const authUrl = buildGmailAuthUrl({
        clientId: 'my-client-id',
        redirectUri: 'http://127.0.0.1:43210/callback',
        state,
        codeChallenge,
      });

      const parsed = new URL(authUrl);
      expect(parsed.origin + parsed.pathname).toBe('https://accounts.google.com/o/oauth2/v2/auth');
      expect(parsed.searchParams.get('client_id')).toBe('my-client-id');
      expect(parsed.searchParams.get('redirect_uri')).toBe('http://127.0.0.1:43210/callback');
      expect(parsed.searchParams.get('response_type')).toBe('code');
      expect(parsed.searchParams.get('scope')).toBe(GMAIL_READONLY_SCOPE);
      expect(parsed.searchParams.get('access_type')).toBe('offline');
      expect(parsed.searchParams.get('prompt')).toBe('consent');
      expect(parsed.searchParams.get('state')).toBe(state);
      expect(parsed.searchParams.get('code_challenge')).toBe(codeChallenge);
      expect(parsed.searchParams.get('code_challenge_method')).toBe('S256');
    });

    it('validates OAuth callback state and rejects mismatches or errors', () => {
      const ok = parseOAuthCallback('/callback?code=auth-code-123&state=expected-state', 'expected-state');
      expect(ok).toEqual({ code: 'auth-code-123' });

      expect(() =>
        parseOAuthCallback('/callback?code=auth-code-123&state=wrong-state', 'expected-state'),
      ).toThrow();
      expect(() =>
        parseOAuthCallback('/callback?error=access_denied&state=expected-state', 'expected-state'),
      ).toThrow();
      expect(() =>
        parseOAuthCallback('/callback?state=expected-state', 'expected-state'),
      ).toThrow();
    });

    it('exchanges authorization code for refresh_token via fetch and hides errors', async () => {
      let receivedBody = '';
      const mockFetch: FetchFn = async (_url, init) => {
        receivedBody = String(init?.body ?? '');
        return jsonResponse({ access_token: 'at', refresh_token: 'rt-new-123' });
      };

      const result = await exchangeGmailAuthCode(
        {
          clientId: 'cid',
          clientSecret: 'csec',
          code: 'auth-code-123',
          codeVerifier: 'verifier-xyz',
          redirectUri: 'http://127.0.0.1:12345/callback',
        },
        mockFetch,
      );
      expect(result).toEqual({ refreshToken: 'rt-new-123' });
      expect(receivedBody).toContain('grant_type=authorization_code');
      expect(receivedBody).toContain('code_verifier=verifier-xyz');

      const failingFetch: FetchFn = async () =>
        new Response('secret-error-body-csec', { status: 400 });
      try {
        await exchangeGmailAuthCode(
          {
            clientId: 'cid',
            clientSecret: 'csec',
            code: 'auth-code-123',
            codeVerifier: 'verifier-xyz',
            redirectUri: 'http://127.0.0.1:12345/callback',
          },
          failingFetch,
        );
        expect.unreachable('should have thrown');
      } catch (err) {
        expect((err as Error).message).not.toContain('secret-error-body');
      }
    });
  });

  describe('SessionManager TOTP auto-login, fetch2faCode, and MCP fetch_2fa_code', () => {
    let browser: Browser;
    let tmpDir: string;
    let originalHomeEnv: string | undefined;
    let originalMasterKey: string | undefined;
    let core: Core;

    beforeAll(async () => {
      browser = await chromium.launch({ headless: true });
    });

    afterAll(async () => {
      await browser.close();
    });

    beforeEach(async () => {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pass-pass-2fa-browser-test-'));
      originalHomeEnv = process.env.PASS_PASS_HOME;
      originalMasterKey = process.env[MASTER_KEY_ENV_VAR];
      process.env.PASS_PASS_HOME = path.join(tmpDir, 'home');
      process.env[MASTER_KEY_ENV_VAR] = crypto.randomBytes(32).toString('base64');
      core = await openCore();
    });

    afterEach(() => {
      core.close();
      if (originalHomeEnv === undefined) {
        delete process.env.PASS_PASS_HOME;
      } else {
        process.env.PASS_PASS_HOME = originalHomeEnv;
      }
      if (originalMasterKey === undefined) {
        delete process.env[MASTER_KEY_ENV_VAR];
      } else {
        process.env[MASTER_KEY_ENV_VAR] = originalMasterKey;
      }
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    function makeContextFactory(routeHandler: (route: Route) => Promise<void> | void): ContextFactory {
      return async (storageState?: string): Promise<BrowserContext> => {
        const context =
          storageState !== undefined
            ? await browser.newContext({
                storageState: JSON.parse(storageState) as StorageStateParam,
              })
            : await browser.newContext();
        await context.route('**/*', async (route) => {
          await routeHandler(route);
        });
        return context;
      };
    }

    it('auto-submits TOTP code when seed is present and returns human_required when seed is absent', async () => {
      const totpSecret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
      const fixedNow = 59_000;
      const expectedCode = generateTotp(totpSecret, fixedNow);
      expect(expectedCode).toBe('287082');

      const site = core.sites.create({
        name: 'TOTP Site',
        loginUrl: 'https://login.example.com/login',
        allowedDomains: ['example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      core.authFlows.upsert({
        siteId: site.id,
        twoFactorType: 'totp',
        codeInputSelector: '#otp',
        codeSubmitSelector: '#otp-submit',
      });
      core.credentials.set({
        siteId: site.id,
        label: 'with-totp',
        username: 'alice',
        password: 'pw1',
        totpSecret,
      });
      core.credentials.set({
        siteId: site.id,
        label: 'no-totp',
        username: 'bob',
        password: 'pw2',
      });

      let submittedOtp = '';

      const contextFactory = makeContextFactory(async (route) => {
        const req = route.request();
        const url = new URL(req.url());
        if (url.hostname !== 'login.example.com') {
          await route.abort();
          return;
        }
        if (url.pathname === '/login') {
          await route.fulfill({
            status: 200,
            contentType: 'text/html',
            body: `<!doctype html><html><body>
              <form method="POST" action="/2fa">
                <input id="username" />
                <input id="password" type="password" />
                <button id="login-btn" type="submit">Go</button>
              </form>
            </body></html>`,
          });
          return;
        }
        if (url.pathname === '/2fa') {
          await route.fulfill({
            status: 200,
            contentType: 'text/html',
            body: `<!doctype html><html><body>
              <form id="otp-form" method="POST" action="/verify">
                <input id="otp" name="code" />
                <button id="otp-submit" type="submit">Verify</button>
              </form>
            </body></html>`,
          });
          return;
        }
        if (url.pathname === '/verify' && req.method() === 'POST') {
          const body = req.postData() ?? '';
          const m = /code=([^&]+)/.exec(body);
          submittedOtp = m?.[1] ?? '';
          await route.fulfill({
            status: 200,
            contentType: 'text/html',
            body:
              submittedOtp === expectedCode
                ? '<!doctype html><html><body><div id="dashboard">OK</div></body></html>'
                : '<!doctype html><html><body>Bad OTP</body></html>',
          });
          return;
        }
        await route.abort();
      });

      const manager = new SessionManager(core, {
        contextFactory,
        now: () => fixedNow,
        navigationTimeoutMs: 5000,
      });
      try {
        // With TOTP secret -> auto logged_in
        const autoRes = await manager.login({ siteId: site.id, account: 'with-totp' });
        expect(autoRes.status).toBe('logged_in');
        expect(submittedOtp).toBe(expectedCode);

        const totpAudits = core.audit.list(10).filter((a) => a.action === 'totp_auto');
        expect(totpAudits).toHaveLength(1);
        expect(totpAudits[0]?.result).toBe('ok');
        expect(JSON.stringify(totpAudits)).not.toContain(expectedCode);

        // Without TOTP secret -> human_required
        const noSeedRes = await manager.login({ siteId: site.id, account: 'no-totp' });
        expect(noSeedRes.status).toBe('human_required');
        expect('sessionId' in noSeedRes).toBe(false);
      } finally {
        await manager.closeAll();
      }
    });

    it('fetch2faCode retries until found, excludes old messageId on retry, handles expiry, rejects wrong method, and returns code-only via MCP', async () => {
      const siteServer = core.sites.create({
        name: 'Email Server 2FA Site',
        loginUrl: 'https://login.example.com/login',
        allowedDomains: ['example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      core.credentials.set({
        siteId: siteServer.id,
        username: 'alice',
        password: 'pw-email-server',
      });
      core.authFlows.upsert({
        siteId: siteServer.id,
        twoFactorType: 'email_code_server',
        codeInputSelector: '#otp',
        codeSubmitSelector: '#otp-submit',
        mailAccount: 'main',
        mailSender: 'auth@example.com',
        mailSubjectPattern: 'Login code',
        codeRegex: '\\b(\\d{6})\\b',
        codeTtlSeconds: 60,
      });

      const siteAi = core.sites.create({
        name: 'Email AI 2FA Site',
        loginUrl: 'https://login.example.com/login',
        allowedDomains: ['example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      core.credentials.set({
        siteId: siteAi.id,
        username: 'alice',
        password: 'pw-email-ai',
      });
      core.authFlows.upsert({
        siteId: siteAi.id,
        twoFactorType: 'email_code_ai',
        codeInputSelector: '#otp',
        codeSubmitSelector: '#otp-submit',
      });

      const contextFactory = makeContextFactory(async (route) => {
        const req = route.request();
        const url = new URL(req.url());
        if (url.hostname !== 'login.example.com') {
          await route.abort();
          return;
        }
        if (url.pathname === '/login') {
          await route.fulfill({
            status: 200,
            contentType: 'text/html',
            body: `<!doctype html><html><body>
              <form method="POST" action="/2fa">
                <input id="username" />
                <input id="password" type="password" />
                <button id="login-btn" type="submit">Go</button>
              </form>
            </body></html>`,
          });
          return;
        }
        if (url.pathname === '/2fa') {
          await route.fulfill({
            status: 200,
            contentType: 'text/html',
            body: `<!doctype html><html><body>
              <form id="otp-form" method="POST" action="/verify">
                <input id="otp" name="code" />
                <button id="otp-submit" type="submit">Verify</button>
              </form>
            </body></html>`,
          });
          return;
        }
        if (url.pathname === '/verify' && req.method() === 'POST') {
          const body = req.postData() ?? '';
          await route.fulfill({
            status: 200,
            contentType: 'text/html',
            body: body.includes('code=222333')
              ? '<!doctype html><html><body><div id="dashboard">OK</div></body></html>'
              : '<!doctype html><html><body>Wrong code</body></html>',
          });
          return;
        }
        await route.abort();
      });

      let currentTime = 1_700_000_000_000;
      let findCalls = 0;
      const recordedQueries: MailCodeQuery[] = [];

      const mockMailReader: MailReader = {
        async findCode(q: MailCodeQuery) {
          recordedQueries.push(q);
          findCalls += 1;
          // 1st call returns null -> triggers retry
          if (findCalls === 1) {
            return null;
          }
          if (!q.excludeMessageIds.includes('msg-1')) {
            return { code: '111222', messageId: 'msg-1' };
          }
          if (!q.excludeMessageIds.includes('msg-2')) {
            return { code: '222333', messageId: 'msg-2' };
          }
          return null;
        },
      };

      const manager = new SessionManager(core, {
        contextFactory,
        mailReader: mockMailReader,
        mailPollIntervalMs: 20,
        mailPollTimeoutMs: 200,
        now: () => currentTime,
        navigationTimeoutMs: 5000,
      });

      const server = createServer(core, manager);
      const client = new Client({ name: 'test-client', version: '0.1.0' });
      const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

      try {
        await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

        // 1. email_code_ai session rejects fetch2faCode and has proper next_action
        const aiLogin = await manager.login({ siteId: siteAi.id });
        expect(aiLogin.status).toBe('2fa_required');
        if (aiLogin.status !== '2fa_required') throw new Error('expected 2fa_required');
        expect(aiLogin.next_action).toContain('hint');
        expect(aiLogin.next_action).toContain('submit_2fa_code');
        await expect(manager.fetch2faCode(aiLogin.sessionId)).rejects.toThrow();

        // 2. email_code_server via MCP: returns 2fa_required with next_action
        const mcpLoginRes = await client.callTool({
          name: 'login',
          arguments: { site_id: siteServer.id },
        });
        const mcpLoginText = (
          (mcpLoginRes as { content?: Array<{ text?: string }> }).content?.[0]?.text ?? ''
        );
        const loginPayload = JSON.parse(mcpLoginText) as {
          status: string;
          sessionId: string;
          method: string;
          next_action: string;
        };
        expect(loginPayload.status).toBe('2fa_required');
        expect(loginPayload.method).toBe('email_code_server');
        expect(loginPayload.next_action).toContain('fetch_2fa_code');

        // 3. First MCP fetch_2fa_code retries once and returns ONLY { code }
        const fetchRes1 = await client.callTool({
          name: 'fetch_2fa_code',
          arguments: { session_id: loginPayload.sessionId },
        });
        const fetchText1 = (
          (fetchRes1 as { content?: Array<{ text?: string }> }).content?.[0]?.text ?? ''
        );
        expect(JSON.parse(fetchText1)).toEqual({ code: '111222' });
        expect(Object.keys(JSON.parse(fetchText1) as Record<string, unknown>)).toEqual(['code']);
        expect(findCalls).toBe(2);

        // 4. Second fetch_2fa_code passes excludeMessageIds: ['msg-1'] and gets msg-2
        const fetchRes2 = await client.callTool({
          name: 'fetch_2fa_code',
          arguments: { session_id: loginPayload.sessionId },
        });
        const fetchText2 = (
          (fetchRes2 as { content?: Array<{ text?: string }> }).content?.[0]?.text ?? ''
        );
        expect(JSON.parse(fetchText2)).toEqual({ code: '222333' });
        expect(recordedQueries[recordedQueries.length - 1]?.excludeMessageIds).toEqual(['msg-1']);

        // 5. After TTL expires -> returns { status: 'expired' }
        currentTime += 61_000;
        const expiredRes = await manager.fetch2faCode(loginPayload.sessionId);
        expect(expiredRes).toEqual({ status: 'expired' });

        // Audit logs must not contain any 2FA codes
        const audits = core.audit.list(50);
        const fetchAudits = audits.filter((a) => a.action === 'fetch_2fa_code');
        expect(fetchAudits.some((a) => a.result === 'ok')).toBe(true);
        expect(fetchAudits.some((a) => a.result === 'expired')).toBe(true);
        expect(JSON.stringify(audits)).not.toContain('111222');
        expect(JSON.stringify(audits)).not.toContain('222333');
      } finally {
        await client.close();
        await server.close();
        await manager.closeAll();
      }
    });
  });
});
