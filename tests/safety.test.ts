import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { chromium, type Browser, type BrowserContext, type Route } from 'playwright';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { assertSafePlaywrightEnv, checkPlaywrightDebugEnv } from '../src/browser/debugGuard.js';
import { SessionManager, type ContextFactory } from '../src/browser/sessionManager.js';
import { main, type CliIo } from '../src/cli/index.js';
import {
  KEYCHAIN_ACCOUNT,
  KEYCHAIN_PENDING_ACCOUNT,
  KeychainKeyProvider,
  MASTER_KEY_ENV_VAR,
  createCredentialsRepo,
  createMailAccountsRepo,
  createSessionStatesRepo,
  createSitesRepo,
  getDataDir,
  getDbPath,
  openCore,
  openDb,
  rotateMasterKey,
  type Core,
  type ExecFileFn,
  type LoginConfig,
} from '../src/core/index.js';
import { createServer } from '../src/mcp/server.js';

type StorageStateParam = NonNullable<Parameters<Browser['newContext']>[0]>['storageState'];

const BASE_LOGIN_CONFIG: LoginConfig = {
  usernameSelector: '#username',
  passwordSelector: '#password',
  submitSelector: '#login-btn',
  successSelector: '#dashboard',
};

function createFakeKeychain(initialMainKey?: Buffer): {
  store: Map<string, string>;
  execFile: ExecFileFn;
  calls: Array<{ file: string; args: readonly string[] }>;
} {
  const store = new Map<string, string>();
  if (initialMainKey) {
    store.set(KEYCHAIN_ACCOUNT, initialMainKey.toString('base64'));
  }
  const calls: Array<{ file: string; args: readonly string[] }> = [];

  const execFile: ExecFileFn = async (file, args) => {
    calls.push({ file, args });
    const sub = args[0];
    const aIdx = args.indexOf('-a');
    const account = aIdx >= 0 ? (args[aIdx + 1] ?? '') : '';

    if (sub === 'find-generic-password') {
      const val = store.get(account);
      if (val === undefined) {
        throw new Error('item not found');
      }
      return { stdout: `${val}\n`, stderr: '' };
    }
    if (sub === 'add-generic-password') {
      const wIdx = args.indexOf('-w');
      const val = wIdx >= 0 ? (args[wIdx + 1] ?? '') : '';
      const hasUpdate = args.includes('-U');
      if (!hasUpdate && store.has(account)) {
        throw new Error('item already exists');
      }
      store.set(account, val);
      return { stdout: '', stderr: '' };
    }
    if (sub === 'delete-generic-password') {
      if (!store.has(account)) {
        throw new Error('item not found');
      }
      store.delete(account);
      return { stdout: '', stderr: '' };
    }
    throw new Error(`Unexpected security subcommand: ${sub}`);
  };

  return { store, execFile, calls };
}

describe('safety features', () => {
  describe('Playwright debug environment guard', () => {
    it('rejects DEBUG containing pw: and any non-empty PWDEBUG, and allows safe env', () => {
      expect(checkPlaywrightDebugEnv({})).toBeNull();
      expect(checkPlaywrightDebugEnv({ DEBUG: 'app:info,http' })).toBeNull();
      expect(checkPlaywrightDebugEnv({ PWDEBUG: '' })).toBeNull();
      expect(() => assertSafePlaywrightEnv({ DEBUG: 'app:info' })).not.toThrow();

      expect(checkPlaywrightDebugEnv({ DEBUG: 'pw:api' })).not.toBeNull();
      expect(checkPlaywrightDebugEnv({ DEBUG: 'other,pw:browser' })).not.toBeNull();
      expect(checkPlaywrightDebugEnv({ DEBUG: 'PW:protocol' })).not.toBeNull();
      expect(checkPlaywrightDebugEnv({ PWDEBUG: '1' })).not.toBeNull();
      expect(checkPlaywrightDebugEnv({ PWDEBUG: 'console' })).not.toBeNull();

      expect(() => assertSafePlaywrightEnv({ DEBUG: 'pw:api' })).toThrow();
      expect(() => assertSafePlaywrightEnv({ PWDEBUG: '1' })).toThrow();
    });
  });

  describe('usage_policy confirm (MCP elicitation) & login rate limiting', () => {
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
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pass-pass-safety-test-'));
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

    function makeLoginContextFactory(succeed = true): ContextFactory {
      return async (storageState?: string): Promise<BrowserContext> => {
        const context =
          storageState !== undefined
            ? await browser.newContext({
                storageState: JSON.parse(storageState) as StorageStateParam,
              })
            : await browser.newContext();
        await context.route('**/*', async (route: Route) => {
          const url = new URL(route.request().url());
          if (url.hostname !== 'login.example.com') {
            await route.abort();
            return;
          }
          if (url.pathname === '/login') {
            await route.fulfill({
              status: 200,
              contentType: 'text/html',
              body: `<!doctype html><html><body>
                <script>
                  if (localStorage.getItem('authed') === '1') {
                    location.replace('https://login.example.com/dashboard');
                  }
                </script>
                <form method="POST" action="/ok">
                  <input id="username" />
                  <input id="password" type="password" />
                  <button id="login-btn" type="submit">Go</button>
                </form>
              </body></html>`,
            });
            return;
          }
          if (url.pathname === '/ok') {
            await route.fulfill({
              status: 200,
              contentType: 'text/html',
              body: succeed
                ? '<!doctype html><html><body><script>localStorage.setItem("authed","1");</script><div id="dashboard">OK</div></body></html>'
                : '<!doctype html><html><body><div>Login failed</div></body></html>',
            });
            return;
          }
          if (url.pathname === '/dashboard') {
            await route.fulfill({
              status: 200,
              contentType: 'text/html',
              body: '<!doctype html><html><body><div id="dashboard">OK</div></body></html>',
            });
            return;
          }
          await route.abort();
        });
        return context;
      };
    }

    it('enforces confirm policy via MCP elicitation (unsupported -> denied, declined -> denied, accepted -> logged_in)', async () => {
      const site = core.sites.create({
        name: 'Important Bank',
        loginUrl: 'https://login.example.com/login',
        allowedDomains: ['example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
        usagePolicy: 'confirm',
      });
      core.credentials.set({
        siteId: site.id,
        label: 'main',
        username: 'alice',
        password: 'bank-password',
      });

      const manager = new SessionManager(core, {
        contextFactory: makeLoginContextFactory(true),
        navigationTimeoutMs: 5000,
      });

      // 1. Client WITHOUT elicitation capability -> denied
      const serverNoElicit = createServer(core, manager);
      const clientNoElicit = new Client({ name: 'no-elicit-client', version: '0.1.0' });
      const [ct1, st1] = InMemoryTransport.createLinkedPair();
      try {
        await Promise.all([serverNoElicit.connect(st1), clientNoElicit.connect(ct1)]);

        // Confirm login tool has NO confirm parameter
        const tools = await clientNoElicit.listTools();
        const loginTool = tools.tools.find((t) => t.name === 'login');
        const props = (loginTool?.inputSchema as { properties?: Record<string, unknown> })?.properties ?? {};
        expect('confirm' in props).toBe(false);

        const res = await clientNoElicit.callTool({
          name: 'login',
          arguments: { site_id: site.id },
        });
        const text = (res as { content?: Array<{ text?: string }> }).content?.[0]?.text ?? '';
        const payload = JSON.parse(text) as { status: string; message: string };
        expect(payload.status).toBe('denied');
        expect(payload.message).toContain('クライアントが確認機能に対応していません');

        expect(
          core.audit.list(5).some((a) => a.action === 'login' && a.detail === 'elicitation unsupported'),
        ).toBe(true);
      } finally {
        await clientNoElicit.close();
        await serverNoElicit.close();
      }

      // 2. Client WITH elicitation capability -> decline then accept
      let userDecision: 'decline' | 'approve_false' | 'approve_true' = 'decline';
      let lastElicitMessage = '';

      const serverElicit = createServer(core, manager);
      const clientElicit = new Client(
        { name: 'elicit-client', version: '0.1.0' },
        { capabilities: { elicitation: {} } },
      );
      clientElicit.setRequestHandler(ElicitRequestSchema, async (req) => {
        lastElicitMessage = req.params.message;
        if (userDecision === 'decline') {
          return { action: 'decline' };
        }
        if (userDecision === 'approve_false') {
          return { action: 'accept', content: { approve: false } };
        }
        return { action: 'accept', content: { approve: true } };
      });
      const [ct2, st2] = InMemoryTransport.createLinkedPair();

      try {
        await Promise.all([serverElicit.connect(st2), clientElicit.connect(ct2)]);

        // Declined
        const resDecline = await clientElicit.callTool({
          name: 'login',
          arguments: { site_id: site.id },
        });
        const declinePayload = JSON.parse(
          (resDecline as { content?: Array<{ text?: string }> }).content?.[0]?.text ?? '',
        ) as { status: string; message: string };
        expect(declinePayload.status).toBe('denied');
        expect(declinePayload.message).toBe('ユーザーが許可しませんでした');
        expect(lastElicitMessage).toContain('Important Bank');
        expect(lastElicitMessage).toContain('main');

        // Accepted with approve: false -> still denied
        userDecision = 'approve_false';
        const resFalse = await clientElicit.callTool({
          name: 'login',
          arguments: { site_id: site.id },
        });
        const falsePayload = JSON.parse(
          (resFalse as { content?: Array<{ text?: string }> }).content?.[0]?.text ?? '',
        ) as { status: string; message: string };
        expect(falsePayload.status).toBe('denied');
        expect(falsePayload.message).toBe('ユーザーが許可しませんでした');

        expect(
          core.audit.list(5).some((a) => a.action === 'login' && a.detail === 'user declined'),
        ).toBe(true);

        // Accepted with approve: true -> logged_in
        userDecision = 'approve_true';
        const resApprove = await clientElicit.callTool({
          name: 'login',
          arguments: { site_id: site.id },
        });
        const approvePayload = JSON.parse(
          (resApprove as { content?: Array<{ text?: string }> }).content?.[0]?.text ?? '',
        ) as { status: string };
        expect(approvePayload.status).toBe('logged_in');
      } finally {
        await clientElicit.close();
        await serverElicit.close();
        await manager.closeAll();
      }
    });

    it('rate-limits login attempts per site across restarts, excludes saved-session reuse, and resets after window', async () => {
      const site = core.sites.create({
        name: 'Rate Limit Site',
        loginUrl: 'https://login.example.com/login',
        allowedDomains: ['example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      const cred = core.credentials.set({
        siteId: site.id,
        username: 'alice',
        password: 'pw',
      });

      let currentTime = 1_700_000_000_000;

      // Saved-session reuse should NOT count toward rate limit
      const mgr1 = new SessionManager(core, {
        contextFactory: makeLoginContextFactory(true),
        now: () => currentTime,
        maxLoginAttempts: 3,
        loginRateLimitWindowMs: 10 * 60 * 1000,
        navigationTimeoutMs: 5000,
      });
      try {
        // Attempt 1 (fresh login, succeeds & saves storageState)
        const r1 = await mgr1.login({ siteId: site.id });
        expect(r1.status).toBe('logged_in');
        if (r1.status === 'logged_in') await mgr1.closeSession(r1.sessionId);

        // 3 more logins reusing saved storageState -> must NOT count toward limit!
        for (let i = 0; i < 3; i += 1) {
          currentTime += 1000;
          const reused = await mgr1.login({ siteId: site.id });
          expect(reused.status).toBe('logged_in');
          if (reused.status === 'logged_in') await mgr1.closeSession(reused.sessionId);
        }

        // Clear storageState so next logins are fresh attempts
        core.sessionStates.remove(cred.id);

        // Attempt 2 (fresh)
        currentTime += 1000;
        const r2 = await mgr1.login({ siteId: site.id });
        expect(r2.status).toBe('logged_in');
        if (r2.status === 'logged_in') await mgr1.closeSession(r2.sessionId);
        core.sessionStates.remove(cred.id);

        // Attempt 3 (fresh) -> hits maxLoginAttempts = 3
        currentTime += 1000;
        const r3 = await mgr1.login({ siteId: site.id });
        expect(r3.status).toBe('logged_in');
        if (r3.status === 'logged_in') await mgr1.closeSession(r3.sessionId);
        core.sessionStates.remove(cred.id);
      } finally {
        await mgr1.closeAll();
      }

      // Simulate restart with a brand new SessionManager sharing the same DB
      const mgr2 = new SessionManager(core, {
        contextFactory: makeLoginContextFactory(true),
        now: () => currentTime,
        maxLoginAttempts: 3,
        loginRateLimitWindowMs: 10 * 60 * 1000,
        navigationTimeoutMs: 5000,
      });
      try {
        currentTime += 1000;
        const blocked = await mgr2.login({ siteId: site.id });
        expect(blocked.status).toBe('denied');
        if (blocked.status === 'denied') {
          expect(blocked.message).toContain('短時間にログインを繰り返したため一時停止中です');
          expect(blocked.message).toContain('分後に再試行してください');
        }

        // Advance time beyond the 10-minute window -> allowed again!
        currentTime += 10 * 60 * 1000 + 5000;
        const allowedAgain = await mgr2.login({ siteId: site.id });
        expect(allowedAgain.status).toBe('logged_in');
      } finally {
        await mgr2.closeAll();
      }
    });

    it('returns failed with restart guidance instead of throwing when credential decryption fails during login', async () => {
      const site = core.sites.create({
        name: 'Rotated While Running Site',
        loginUrl: 'https://login.example.com/login',
        allowedDomains: ['example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      // Save credential encrypted with a DIFFERENT key (simulating rotated key while MCP still holds old key)
      const rotatedKey = crypto.randomBytes(32);
      const rotatedCreds = createCredentialsRepo(core.db, rotatedKey);
      rotatedCreds.set({
        siteId: site.id,
        username: 'alice',
        password: 'encrypted-with-new-key',
      });

      const manager = new SessionManager(core, {
        contextFactory: makeLoginContextFactory(true),
      });
      try {
        const res = await manager.login({ siteId: site.id });
        expect(res).toEqual({
          status: 'failed',
          message:
            '認証情報を復号できませんでした。暗号鍵を入れ替えた場合は MCP サーバーを再起動してください',
        });
      } finally {
        await manager.closeAll();
      }
    });
  });

  describe('key rotation, rollback, pending recovery, and doctor', () => {
    let tmpDir: string;
    let originalHomeEnv: string | undefined;
    let originalMasterKey: string | undefined;

    beforeEach(() => {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pass-pass-rotate-doctor-test-'));
      originalHomeEnv = process.env.PASS_PASS_HOME;
      originalMasterKey = process.env[MASTER_KEY_ENV_VAR];
      process.env.PASS_PASS_HOME = path.join(tmpDir, 'home');
      delete process.env[MASTER_KEY_ENV_VAR];
    });

    afterEach(() => {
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

    it('rotates master key across all encrypted tables, old key fails, new key decrypts', async () => {
      const oldKey = crypto.randomBytes(32);
      const fakeKc = createFakeKeychain(oldKey);
      const provider = new KeychainKeyProvider(fakeKc.execFile);

      const db = openDb();
      try {
        const sites = createSitesRepo(db);
        const creds = createCredentialsRepo(db, oldKey);
        const sessions = createSessionStatesRepo(db, oldKey);
        const mails = createMailAccountsRepo(db, oldKey);

        const site = sites.create({
          name: 'Rotate Site',
          loginUrl: 'https://rotate.example.com/login',
          allowedDomains: ['rotate.example.com'],
          loginConfig: BASE_LOGIN_CONFIG,
        });
        const cred = creds.set({
          siteId: site.id,
          username: 'alice',
          password: 'rotate-password-1',
          totpSecret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
        });
        sessions.save(cred.id, '{"cookies":[{"name":"sid","value":"xyz"}]}');
        mails.upsertGmail({
          name: 'gmail-main',
          clientId: 'cid-1',
          clientSecret: 'csec-1',
          refreshToken: 'rtok-1',
        });

        // Run CLI rotate-key --yes with injected keychainProvider
        let stdout = '';
        let stderr = '';
        const io: CliIo = {
          stdout(t) {
            stdout += t;
          },
          stderr(t) {
            stderr += t;
          },
          async readSecret() {
            throw new Error('unexpected');
          },
          async readLine() {
            throw new Error('unexpected');
          },
          async readStdin() {
            return '';
          },
        };

        const code = await main(['node', 'pass-pass', 'rotate-key', '--yes'], io, {
          keychainProvider: provider,
        });
        expect(code).toBe(0);
        expect(stderr).toBe('');
        expect(stdout).toContain('Rotated master key');

        // Pending key should be deleted and main key updated to a new 32-byte key
        expect(fakeKc.store.has(KEYCHAIN_PENDING_ACCOUNT)).toBe(false);
        const newKey = Buffer.from(fakeKc.store.get(KEYCHAIN_ACCOUNT)!, 'base64');
        expect(newKey.length).toBe(32);
        expect(newKey.equals(oldKey)).toBe(false);

        // New key decrypts everything
        const newCreds = createCredentialsRepo(db, newKey);
        const newSessions = createSessionStatesRepo(db, newKey);
        const newMails = createMailAccountsRepo(db, newKey);

        expect(newCreds.getDecrypted(cred.id)?.password).toBe('rotate-password-1');
        expect(newCreds.getDecrypted(cred.id)?.totpSecret).toBe('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
        expect(newSessions.load(cred.id)).toBe('{"cookies":[{"name":"sid","value":"xyz"}]}');
        expect(newMails.getDecrypted('gmail-main')?.clientSecret).toBe('csec-1');
        expect(newMails.getDecrypted('gmail-main')?.refreshToken).toBe('rtok-1');

        // Old key can NO LONGER decrypt any table
        expect(() => creds.getDecrypted(cred.id)).toThrow('Decryption failed');
        expect(() => mails.getDecrypted('gmail-main')).toThrow('Decryption failed');
        // sessionStates.load with wrong key deletes the stale row and returns null
        expect(sessions.load(cred.id)).toBeNull();

        // Audit log records admin rotate_key
        const audits = db
          .prepare("SELECT actor, action, result FROM audit_logs WHERE action = 'rotate_key'")
          .all() as Array<{ actor: string; action: string; result: string }>;
        expect(audits).toEqual([{ actor: 'admin', action: 'rotate_key', result: 'ok' }]);
      } finally {
        db.close();
      }
    });

    it('rolls back entire DB transaction and keeps old key readable if rotation fails mid-way', async () => {
      const oldKey = crypto.randomBytes(32);
      const fakeKc = createFakeKeychain(oldKey);
      const provider = new KeychainKeyProvider(fakeKc.execFile);

      const db = openDb(':memory:');
      try {
        const sites = createSitesRepo(db);
        const creds = createCredentialsRepo(db, oldKey);
        const site = sites.create({
          name: 'Rollback Site',
          loginUrl: 'https://rollback.example.com/login',
          allowedDomains: ['rollback.example.com'],
          loginConfig: BASE_LOGIN_CONFIG,
        });
        const cred = creds.set({
          siteId: site.id,
          username: 'alice',
          password: 'keep-me-readable',
        });

        // Insert a corrupted ciphertext in mail_accounts to force failure AFTER credentials were re-encrypted
        const now = new Date().toISOString();
        db.prepare(
          `INSERT INTO mail_accounts (name, provider, client_id, client_secret_enc, refresh_token_enc, created_at, updated_at)
           VALUES (?, 'gmail', ?, ?, ?, ?, ?)`,
        ).run('broken', 'cid', Buffer.from('corrupt'), Buffer.from('corrupt'), now, now);

        await expect(rotateMasterKey(db, provider)).rejects.toThrow('Decryption failed');

        // Pending key cleaned up, main key unchanged, credentials rolled back and still readable with oldKey
        expect(fakeKc.store.has(KEYCHAIN_PENDING_ACCOUNT)).toBe(false);
        expect(Buffer.from(fakeKc.store.get(KEYCHAIN_ACCOUNT)!, 'base64')).toEqual(oldKey);
        expect(creds.getDecrypted(cred.id)?.password).toBe('keep-me-readable');
      } finally {
        db.close();
      }
    });

    it('recovers automatically on startup when master-key-pending is left behind', async () => {
      const oldKey = crypto.randomBytes(32);
      const newKey = crypto.randomBytes(32);

      // Scenario A: DB already committed with newKey, crashed before overwriting master-key
      const dbA = openDb(':memory:');
      try {
        const sites = createSitesRepo(dbA);
        const credsNew = createCredentialsRepo(dbA, newKey);
        const site = sites.create({
          name: 'Recover A',
          loginUrl: 'https://a.example.com/login',
          allowedDomains: ['a.example.com'],
          loginConfig: BASE_LOGIN_CONFIG,
        });
        credsNew.set({ siteId: site.id, username: 'u', password: 'p' });

        const fakeKcA = createFakeKeychain(oldKey);
        fakeKcA.store.set(KEYCHAIN_PENDING_ACCOUNT, newKey.toString('base64'));

        const providerA = new KeychainKeyProvider(fakeKcA.execFile);
        const recoveredA = await providerA.getKey(dbA);
        expect(recoveredA).toEqual(newKey);
        expect(Buffer.from(fakeKcA.store.get(KEYCHAIN_ACCOUNT)!, 'base64')).toEqual(newKey);
        expect(fakeKcA.store.has(KEYCHAIN_PENDING_ACCOUNT)).toBe(false);
      } finally {
        dbA.close();
      }

      // Scenario B: DB still encrypted with oldKey, crashed before deleting master-key-pending
      const dbB = openDb(':memory:');
      try {
        const sites = createSitesRepo(dbB);
        const credsOld = createCredentialsRepo(dbB, oldKey);
        const site = sites.create({
          name: 'Recover B',
          loginUrl: 'https://b.example.com/login',
          allowedDomains: ['b.example.com'],
          loginConfig: BASE_LOGIN_CONFIG,
        });
        credsOld.set({ siteId: site.id, username: 'u', password: 'p' });

        const fakeKcB = createFakeKeychain(oldKey);
        fakeKcB.store.set(KEYCHAIN_PENDING_ACCOUNT, newKey.toString('base64'));

        const providerB = new KeychainKeyProvider(fakeKcB.execFile);
        const recoveredB = await providerB.getKey(dbB);
        expect(recoveredB).toEqual(oldKey);
        expect(Buffer.from(fakeKcB.store.get(KEYCHAIN_ACCOUNT)!, 'base64')).toEqual(oldKey);
        expect(fakeKcB.store.has(KEYCHAIN_PENDING_ACCOUNT)).toBe(false);
      } finally {
        dbB.close();
      }
    });

    it('rejects rotate-key when PASS_PASS_MASTER_KEY is set and requires yes confirmation without --yes', async () => {
      process.env[MASTER_KEY_ENV_VAR] = crypto.randomBytes(32).toString('base64');

      let stderr = '';
      const io: CliIo = {
        stdout() {},
        stderr(t) {
          stderr += t;
        },
        async readSecret() {
          throw new Error('unexpected');
        },
        async readLine() {
          return 'no';
        },
        async readStdin() {
          return '';
        },
      };

      const envCode = await main(['node', 'pass-pass', 'rotate-key', '--yes'], io);
      expect(envCode).toBe(1);
      expect(stderr).toContain(MASTER_KEY_ENV_VAR);

      delete process.env[MASTER_KEY_ENV_VAR];
      stderr = '';
      const cancelCode = await main(['node', 'pass-pass', 'rotate-key'], io);
      expect(cancelCode).toBe(1);
      expect(stderr).toContain('キャンセル');
    });

    it('doctor reports OK/WARN/NG, fixes permissions with --fix, and detects key mismatch without leaking secrets', async () => {
      const testKey = crypto.randomBytes(32);
      process.env[MASTER_KEY_ENV_VAR] = testKey.toString('base64');

      const secretPassword = 'DoctorHiddenPassword!555';
      const core = await openCore();
      try {
        const site = core.sites.create({
          name: 'Doctor Site',
          loginUrl: 'https://doc.example.com/login',
          allowedDomains: ['doc.example.com'],
          loginConfig: BASE_LOGIN_CONFIG,
        });
        core.credentials.set({
          siteId: site.id,
          username: 'alice',
          password: secretPassword,
        });
      } finally {
        core.close();
      }

      const runDoctor = async (args: string[]) => {
        let stdout = '';
        let stderr = '';
        const io: CliIo = {
          stdout(t) {
            stdout += t;
          },
          stderr(t) {
            stderr += t;
          },
          async readSecret() {
            throw new Error('unexpected');
          },
          async readLine() {
            throw new Error('unexpected');
          },
          async readStdin() {
            return '';
          },
        };
        const code = await main(['node', 'pass-pass', ...args], io, {
          checkChromium: async () => {},
        });
        return { code, stdout, stderr };
      };

      // 1. Healthy state -> all OK, exit 0, no secrets in output
      const okRes = await runDoctor(['doctor']);
      expect(okRes.code).toBe(0);
      expect(okRes.stdout).toContain('[OK]');
      expect(okRes.stdout).not.toContain('[NG]');
      expect(okRes.stdout).not.toContain(secretPassword);
      expect(okRes.stdout).not.toContain(testKey.toString('base64'));

      // 2. Loose permissions -> WARN, then --fix restores 0700 / 0600
      fs.chmodSync(getDataDir(), 0o755);
      fs.chmodSync(getDbPath(), 0o644);

      const warnRes = await runDoctor(['doctor']);
      expect(warnRes.code).toBe(0);
      expect(warnRes.stdout).toContain('[WARN] data-dir');
      expect(warnRes.stdout).toContain('[WARN] db-file');

      const fixRes = await runDoctor(['doctor', '--fix']);
      expect(fixRes.code).toBe(0);
      expect(fixRes.stdout).not.toContain('[WARN]');
      expect(fs.statSync(getDataDir()).mode & 0o777).toBe(0o700);
      expect(fs.statSync(getDbPath()).mode & 0o777).toBe(0o600);

      // 3. Wrong master key -> NG on decrypt-check, exit code 1
      process.env[MASTER_KEY_ENV_VAR] = crypto.randomBytes(32).toString('base64');
      const ngRes = await runDoctor(['doctor']);
      expect(ngRes.code).toBe(1);
      expect(ngRes.stdout).toContain('[NG]   decrypt-check');
    });
  });
});
