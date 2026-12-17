import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  MASTER_KEY_ENV_VAR,
  allowedDomainSchema,
  openCore,
  openDb,
  createAliasesRepo,
  createAuditRepo,
  createAuthFlowsRepo,
  createCredentialsRepo,
  createSessionStatesRepo,
  createSitesRepo,
  type LoginConfig,
} from '../src/core/index.js';

const BASE_LOGIN_CONFIG: LoginConfig = {
  usernameSelector: '#username',
  passwordSelector: '#password',
  submitSelector: 'button[type="submit"]',
  successSelector: '.dashboard',
  successUrlPattern: '^https://example\\.com/dashboard',
};

describe('repositories', () => {
  const testKey = crypto.randomBytes(32);

  describe('sites', () => {
    it('supports create, get, list (enabled only vs all), update, and setEnabled', () => {
      const db = openDb(':memory:');
      try {
        const sites = createSitesRepo(db);

        const created = sites.create({
          name: '楽天 銀行（個人）',
          loginUrl: 'https://login.example.com/auth',
          allowedDomains: ['Example.COM'],
          loginConfig: BASE_LOGIN_CONFIG,
        });

        expect(created.id).toBeGreaterThan(0);
        expect(created.name).toBe('楽天 銀行（個人）');
        expect(created.nameNormalized).toBe('楽天銀行個人');
        expect(created.allowedDomains).toEqual(['example.com']);
        expect(created.loginConfig).toEqual(BASE_LOGIN_CONFIG);
        expect(created.usagePolicy).toBe('normal');
        expect(created.enabled).toBe(true);

        expect(sites.get(created.id)).toEqual(created);
        expect(sites.get(99999)).toBeNull();

        const updated = sites.update(created.id, {
          name: '楽天銀行 法人',
          usagePolicy: 'read_only',
          allowedDomains: ['example.com', 'auth.example.com'],
          loginUrl: 'https://auth.example.com/signin',
        });
        expect(updated.name).toBe('楽天銀行 法人');
        expect(updated.nameNormalized).toBe('楽天銀行法人');
        expect(updated.usagePolicy).toBe('read_only');
        expect(updated.allowedDomains).toEqual(['example.com', 'auth.example.com']);

        const second = sites.create({
          name: 'Second Site',
          loginUrl: 'https://second.test/login',
          allowedDomains: ['second.test'],
          loginConfig: {
            usernameSelector: 'input[name="email"]',
            passwordSelector: 'input[name="pass"]',
            submitSelector: '#go',
          },
        });

        sites.setEnabled(created.id, false);
        expect(sites.get(created.id)?.enabled).toBe(false);

        const enabledList = sites.list();
        expect(enabledList.map((s) => s.id)).toEqual([second.id]);

        const allList = sites.list({ includeDisabled: true });
        expect(allList.map((s) => s.id)).toEqual([created.id, second.id]);
      } finally {
        db.close();
      }
    });

    it('validates login_url protocol and domain matching against allowed_domains', () => {
      const db = openDb(':memory:');
      try {
        const sites = createSitesRepo(db);

        // Exact match passes
        const s1 = sites.create({
          name: 'Exact Match',
          loginUrl: 'https://example.com/login',
          allowedDomains: ['example.com'],
          loginConfig: BASE_LOGIN_CONFIG,
        });
        expect(s1.loginUrl).toBe('https://example.com/login');

        // Subdomain match passes
        const s2 = sites.create({
          name: 'Subdomain Match',
          loginUrl: 'https://sso.login.example.com/login',
          allowedDomains: ['example.com'],
          loginConfig: BASE_LOGIN_CONFIG,
        });
        expect(s2.loginUrl).toBe('https://sso.login.example.com/login');

        // Non-HTTPS fails
        expect(() =>
          sites.create({
            name: 'Http Site',
            loginUrl: 'http://example.com/login',
            allowedDomains: ['example.com'],
            loginConfig: BASE_LOGIN_CONFIG,
          }),
        ).toThrow('https');

        // Unrelated domain fails
        expect(() =>
          sites.create({
            name: 'Wrong Domain',
            loginUrl: 'https://other.com/login',
            allowedDomains: ['example.com'],
            loginConfig: BASE_LOGIN_CONFIG,
          }),
        ).toThrow('allowed_domains');

        // Lookalike suffix domain (evil-example.com) must NOT match example.com
        expect(() =>
          sites.create({
            name: 'Lookalike Domain',
            loginUrl: 'https://evil-example.com/login',
            allowedDomains: ['example.com'],
            loginConfig: BASE_LOGIN_CONFIG,
          }),
        ).toThrow('allowed_domains');

        // Updating allowedDomains so existing loginUrl no longer matches must fail
        expect(() =>
          sites.update(s1.id, {
            allowedDomains: ['other.com'],
          }),
        ).toThrow('allowed_domains');

        // Invalid loginConfig or allowedDomains fails zod validation
        expect(() =>
          sites.create({
            name: 'Bad Config',
            loginUrl: 'https://example.com/login',
            allowedDomains: ['example.com'],
            loginConfig: {
              usernameSelector: '',
              passwordSelector: '#p',
              submitSelector: '#s',
            },
          }),
        ).toThrow();

        expect(() =>
          sites.create({
            name: 'Empty Domains',
            loginUrl: 'https://example.com/login',
            allowedDomains: [],
            loginConfig: BASE_LOGIN_CONFIG,
          }),
        ).toThrow();

        // Single-label domains like com and localhost must be rejected
        expect(() =>
          sites.create({
            name: 'TLD Only',
            loginUrl: 'https://evil.com/login',
            allowedDomains: ['com'],
            loginConfig: BASE_LOGIN_CONFIG,
          }),
        ).toThrow();

        expect(() =>
          sites.create({
            name: 'Localhost',
            loginUrl: 'https://localhost/login',
            allowedDomains: ['localhost'],
            loginConfig: BASE_LOGIN_CONFIG,
          }),
        ).toThrow();

        // Multi-label domains like example.com and login.example.co.jp are accepted
        const s3 = sites.create({
          name: 'Multi Label',
          loginUrl: 'https://login.example.co.jp/auth',
          allowedDomains: ['example.com', 'login.example.co.jp'],
          loginConfig: BASE_LOGIN_CONFIG,
        });
        expect(s3.allowedDomains).toEqual(['example.com', 'login.example.co.jp']);

        // Label length (<= 63) and total domain length (<= 253) limits
        expect(allowedDomainSchema.safeParse('com').success).toBe(false);
        expect(allowedDomainSchema.safeParse('localhost').success).toBe(false);
        expect(allowedDomainSchema.safeParse('example.com').success).toBe(true);
        expect(allowedDomainSchema.safeParse('login.example.co.jp').success).toBe(true);
        expect(allowedDomainSchema.safeParse(`${'a'.repeat(63)}.com`).success).toBe(true);
        expect(allowedDomainSchema.safeParse(`${'a'.repeat(64)}.com`).success).toBe(false);
        const max253 = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(57)}.com`;
        expect(max253.length).toBe(253);
        expect(allowedDomainSchema.safeParse(max253).success).toBe(true);
        const over254 = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(58)}.com`;
        expect(over254.length).toBe(254);
        expect(allowedDomainSchema.safeParse(over254).success).toBe(false);
      } finally {
        db.close();
      }
    });
  });

  describe('aliases', () => {
    it('supports add, listBySite, remove, and findConflicts across site names and aliases', () => {
      const db = openDb(':memory:');
      try {
        const sites = createSitesRepo(db);
        const aliases = createAliasesRepo(db);

        const siteA = sites.create({
          name: '楽天銀行',
          loginUrl: 'https://rakuten-bank.example/login',
          allowedDomains: ['rakuten-bank.example'],
          loginConfig: BASE_LOGIN_CONFIG,
        });
        const siteB = sites.create({
          name: 'みずほ銀行',
          loginUrl: 'https://mizuho.example/login',
          allowedDomains: ['mizuho.example'],
          loginConfig: BASE_LOGIN_CONFIG,
        });

        const added = aliases.add(siteA.id, 'らくてん・バンク');
        expect(added.aliasNormalized).toBe('ラクテンバンク');

        const addedB = aliases.add(siteB.id, 'Mizuho Bank');
        expect(aliases.listBySite(siteA.id)).toEqual([added]);
        expect(aliases.listBySite(siteB.id)).toEqual([addedB]);

        // Conflict with siteB's canonical name (hiragana vs katakana)
        const nameConflicts = aliases.findConflicts('ミズホ銀行', siteA.id);
        expect(nameConflicts).toEqual([
          {
            siteId: siteB.id,
            siteName: 'みずほ銀行',
            matchedBy: 'name',
            matchedValue: 'みずほ銀行',
          },
        ]);

        // Conflict with siteB's alias (case/whitespace insensitive)
        const aliasConflicts = aliases.findConflicts('mizuho-bank', siteA.id);
        expect(aliasConflicts).toEqual([
          {
            siteId: siteB.id,
            siteName: 'みずほ銀行',
            matchedBy: 'alias',
            matchedValue: 'Mizuho Bank',
          },
        ]);

        // Excluding siteB should return no conflict
        expect(aliases.findConflicts('ミズホ銀行', siteB.id)).toEqual([]);

        // Remove by id and by (siteId, alias)
        expect(aliases.remove(added.id)).toBe(true);
        expect(aliases.remove(added.id)).toBe(false);
        expect(aliases.listBySite(siteA.id)).toEqual([]);

        expect(aliases.remove(siteB.id, 'mizuho bank')).toBe(true);
        expect(aliases.listBySite(siteB.id)).toEqual([]);
      } finally {
        db.close();
      }
    });
  });

  describe('credentials', () => {
    it('encrypts secrets in DB, hides passwords in listBySite, decrypts via getDecrypted, and updates by (site_id, label)', () => {
      const db = openDb(':memory:');
      try {
        const sites = createSitesRepo(db);
        const credentials = createCredentialsRepo(db, testKey);

        const site = sites.create({
          name: 'Example',
          loginUrl: 'https://example.com/login',
          allowedDomains: ['example.com'],
          loginConfig: BASE_LOGIN_CONFIG,
        });

        const plainPassword = 'MySuperSecretPassword!99';
        const plainTotp = 'JBSWY3DPEHPK3PXP';

        const created = credentials.set({
          siteId: site.id,
          username: 'alice@example.com',
          password: plainPassword,
          totpSecret: plainTotp,
        });

        expect(created.label).toBe('default');
        expect(created.username).toBe('alice@example.com');
        expect(created.hasTotp).toBe(true);
        expect(created.enabled).toBe(true);
        expect('password' in created).toBe(false);
        expect('totpSecret' in created).toBe(false);

        // Verify listBySite does not include password or totpSecret
        const listed = credentials.listBySite(site.id);
        expect(listed).toHaveLength(1);
        expect('password' in listed[0]!).toBe(false);
        expect('password_enc' in listed[0]!).toBe(false);
        expect('totpSecret' in listed[0]!).toBe(false);
        expect(JSON.stringify(listed)).not.toContain(plainPassword);
        expect(JSON.stringify(listed)).not.toContain(plainTotp);

        // Verify raw DB BLOB does not contain plaintext password or TOTP secret
        const rawRow = db
          .prepare('SELECT password_enc, totp_secret_enc FROM credentials WHERE id = ?')
          .get(created.id) as {
          password_enc: Uint8Array;
          totp_secret_enc: Uint8Array;
        };
        const rawPasswordBuf = Buffer.from(rawRow.password_enc);
        const rawTotpBuf = Buffer.from(rawRow.totp_secret_enc);
        expect(rawPasswordBuf.includes(Buffer.from(plainPassword, 'utf8'))).toBe(false);
        expect(rawTotpBuf.includes(Buffer.from(plainTotp, 'utf8'))).toBe(false);

        // getDecrypted returns plaintext password and TOTP secret
        const decrypted = credentials.getDecrypted(created.id);
        expect(decrypted).not.toBeNull();
        expect(decrypted?.password).toBe(plainPassword);
        expect(decrypted?.totpSecret).toBe(plainTotp);

        // Updating same (siteId, label) preserves id and updates password
        const updatedPassword = 'RotatedPassword#2026';
        const updated = credentials.set({
          siteId: site.id,
          label: 'default',
          username: 'alice-new@example.com',
          password: updatedPassword,
        });
        expect(updated.id).toBe(created.id);
        expect(updated.username).toBe('alice-new@example.com');
        expect(updated.hasTotp).toBe(true); // preserved when totpSecret is omitted

        const decryptedAfterUpdate = credentials.getDecrypted(created.id);
        expect(decryptedAfterUpdate?.password).toBe(updatedPassword);
        expect(decryptedAfterUpdate?.totpSecret).toBe(plainTotp);

        // Clearing totpSecret explicitly sets it to null
        const clearedTotp = credentials.set({
          siteId: site.id,
          label: 'default',
          username: 'alice-new@example.com',
          password: updatedPassword,
          totpSecret: null,
        });
        expect(clearedTotp.hasTotp).toBe(false);
        expect(credentials.getDecrypted(created.id)?.totpSecret).toBeNull();

        // setEnabled toggles enabled flag
        const disabled = credentials.setEnabled(created.id, false);
        expect(disabled.enabled).toBe(false);
        expect(credentials.listBySite(site.id, { enabledOnly: true })).toHaveLength(0);
        expect(credentials.listBySite(site.id)).toHaveLength(1);
      } finally {
        db.close();
      }
    });
  });

  describe('authFlows', () => {
    it('returns default two_factor_type none when no row exists and supports upsert', () => {
      const db = openDb(':memory:');
      try {
        const sites = createSitesRepo(db);
        const authFlows = createAuthFlowsRepo(db);

        const site = sites.create({
          name: '2FA Site',
          loginUrl: 'https://2fa.example.com/login',
          allowedDomains: ['2fa.example.com'],
          loginConfig: BASE_LOGIN_CONFIG,
        });

        const initial = authFlows.get(site.id);
        expect(initial).toEqual({
          siteId: site.id,
          twoFactorType: 'none',
          codeInputSelector: null,
          codeSubmitSelector: null,
          mailAccount: null,
          mailSender: null,
          mailSubjectPattern: null,
          codeRegex: null,
          codeTtlSeconds: 300,
          rememberDevice: false,
          rememberDeviceSelector: null,
        });

        const upserted = authFlows.upsert({
          siteId: site.id,
          twoFactorType: 'totp',
          codeInputSelector: '#otp',
          codeSubmitSelector: '#verify',
          codeTtlSeconds: 120,
          rememberDevice: true,
          rememberDeviceSelector: '#trust-device',
        });
        expect(upserted.twoFactorType).toBe('totp');
        expect(upserted.codeInputSelector).toBe('#otp');
        expect(upserted.codeTtlSeconds).toBe(120);
        expect(upserted.rememberDevice).toBe(true);
        expect(authFlows.get(site.id)).toEqual(upserted);

        const updated = authFlows.upsert({
          siteId: site.id,
          twoFactorType: 'email_code_ai',
          codeInputSelector: '#email-code',
          codeSubmitSelector: '#email-submit',
          mailAccount: 'me@example.com',
          mailSender: 'no-reply@2fa.example.com',
          mailSubjectPattern: '[認証コード',
        });
        expect(updated.twoFactorType).toBe('email_code_ai');
        expect(updated.mailAccount).toBe('me@example.com');
        expect(updated.mailSubjectPattern).toBe('[認証コード');
        expect(updated.rememberDevice).toBe(false);
      } finally {
        db.close();
      }
    });

    it('validates codeRegex and required fields per twoFactorType and rememberDevice', () => {
      const db = openDb(':memory:');
      try {
        const sites = createSitesRepo(db);
        const authFlows = createAuthFlowsRepo(db);

        const site = sites.create({
          name: '2FA Validation Site',
          loginUrl: 'https://2fa-val.example.com/login',
          allowedDomains: ['2fa-val.example.com'],
          loginConfig: BASE_LOGIN_CONFIG,
        });

        // none / push / manual succeed without code selectors
        for (const type of ['none', 'push', 'manual'] as const) {
          const flow = authFlows.upsert({ siteId: site.id, twoFactorType: type });
          expect(flow.twoFactorType).toBe(type);
        }

        // email_code_ai / totp / sms_code require codeInputSelector and codeSubmitSelector
        for (const type of ['email_code_ai', 'totp', 'sms_code'] as const) {
          expect(() =>
            authFlows.upsert({
              siteId: site.id,
              twoFactorType: type,
              codeSubmitSelector: '#submit',
            }),
          ).toThrow();

          expect(() =>
            authFlows.upsert({
              siteId: site.id,
              twoFactorType: type,
              codeInputSelector: '#code',
            }),
          ).toThrow();

          const ok = authFlows.upsert({
            siteId: site.id,
            twoFactorType: type,
            codeInputSelector: '#code',
            codeSubmitSelector: '#submit',
          });
          expect(ok.twoFactorType).toBe(type);
        }

        // email_code_server requires codeInputSelector, codeSubmitSelector, mailAccount, mailSender, codeRegex
        const validServerInput = {
          siteId: site.id,
          twoFactorType: 'email_code_server' as const,
          codeInputSelector: '#code',
          codeSubmitSelector: '#submit',
          mailAccount: 'user@example.com',
          mailSender: 'auth@2fa-val.example.com',
          codeRegex: '\\b(\\d{6})\\b',
        };
        expect(authFlows.upsert(validServerInput).twoFactorType).toBe('email_code_server');

        for (const omitKey of [
          'codeInputSelector',
          'codeSubmitSelector',
          'mailAccount',
          'mailSender',
          'codeRegex',
        ] as const) {
          const invalid = { ...validServerInput, [omitKey]: null };
          expect(() => authFlows.upsert(invalid)).toThrow();
        }

        // Invalid codeRegex must fail
        expect(() =>
          authFlows.upsert({
            ...validServerInput,
            codeRegex: '[unclosed',
          }),
        ).toThrow();

        // rememberDevice: true requires rememberDeviceSelector
        expect(() =>
          authFlows.upsert({
            siteId: site.id,
            twoFactorType: 'none',
            rememberDevice: true,
          }),
        ).toThrow();

        const withRemember = authFlows.upsert({
          siteId: site.id,
          twoFactorType: 'none',
          rememberDevice: true,
          rememberDeviceSelector: '#remember',
        });
        expect(withRemember.rememberDevice).toBe(true);
        expect(withRemember.rememberDeviceSelector).toBe('#remember');
      } finally {
        db.close();
      }
    });
  });

  describe('sessionStates', () => {
    it('encrypts storageState in DB, loads decrypted value, and removes it', () => {
      const db = openDb(':memory:');
      try {
        const sites = createSitesRepo(db);
        const credentials = createCredentialsRepo(db, testKey);
        const sessionStates = createSessionStatesRepo(db, testKey);

        const site = sites.create({
          name: 'Session Site',
          loginUrl: 'https://session.example.com/login',
          allowedDomains: ['session.example.com'],
          loginConfig: BASE_LOGIN_CONFIG,
        });
        const cred = credentials.set({
          siteId: site.id,
          username: 'bob',
          password: 'bob-password',
        });

        expect(sessionStates.load(cred.id)).toBeNull();

        const storageJson = JSON.stringify({
          cookies: [{ name: 'session_id', value: 'secret-cookie-value-42' }],
          origins: [],
        });
        sessionStates.save(cred.id, storageJson);

        // Verify DB does not contain plaintext cookie value
        const raw = db
          .prepare('SELECT storage_state_enc FROM session_states WHERE credential_id = ?')
          .get(cred.id) as { storage_state_enc: Uint8Array };
        expect(Buffer.from(raw.storage_state_enc).includes(Buffer.from('secret-cookie-value-42'))).toBe(
          false,
        );

        expect(sessionStates.load(cred.id)).toBe(storageJson);

        // Overwrite existing state
        const storageJson2 = JSON.stringify({ cookies: [], origins: [] });
        sessionStates.save(cred.id, storageJson2);
        expect(sessionStates.load(cred.id)).toBe(storageJson2);

        expect(sessionStates.remove(cred.id)).toBe(true);
        expect(sessionStates.remove(cred.id)).toBe(false);
        expect(sessionStates.load(cred.id)).toBeNull();

        // Undecryptable storageState (e.g. encrypted with an old key) is deleted and load returns null
        const otherKey = crypto.randomBytes(32);
        const otherSessionStates = createSessionStatesRepo(db, otherKey);
        otherSessionStates.save(cred.id, '{"cookies":[{"name":"stale","value":"1"}]}');

        expect(sessionStates.load(cred.id)).toBeNull();
        const rowAfterCleanup = db
          .prepare('SELECT credential_id FROM session_states WHERE credential_id = ?')
          .get(cred.id);
        expect(rowAfterCleanup).toBeUndefined();
      } finally {
        db.close();
      }
    });
  });

  describe('audit', () => {
    it('logs entries, respects limit in reverse chronological order, and redacts sensitive key=value patterns', () => {
      const db = openDb(':memory:');
      try {
        const audit = createAuditRepo(db);

        const e1 = audit.log({
          actor: 'admin',
          action: 'site.create',
          siteId: 1,
          result: 'ok',
          detail: 'created site',
        });
        const e2 = audit.log({
          actor: 'ai',
          action: 'login',
          siteId: 1,
          result: 'error',
          detail: 'failed with password=hunter2 and cookie: sid=abc',
        });
        const e3 = audit.log({
          actor: 'admin',
          action: 'credential.update',
          siteId: 1,
          result: 'ok',
          detail: 'password updated',
        });

        expect(e2.detail).not.toContain('hunter2');
        expect(e2.detail).not.toContain('sid=abc');
        expect(e3.detail).toBe('password updated');

        const latestTwo = audit.list(2);
        expect(latestTwo.map((e) => e.id)).toEqual([e3.id, e2.id]);
        expect(audit.list(10).map((e) => e.id)).toEqual([e3.id, e2.id, e1.id]);
      } finally {
        db.close();
      }
    });
  });

  describe('openCore', () => {
    let tmpDir: string;
    let originalHomeEnv: string | undefined;
    let originalMasterKey: string | undefined;

    beforeEach(() => {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pass-pass-core-test-'));
      originalHomeEnv = process.env.PASS_PASS_HOME;
      originalMasterKey = process.env[MASTER_KEY_ENV_VAR];
      process.env.PASS_PASS_HOME = path.join(tmpDir, 'home');
      process.env[MASTER_KEY_ENV_VAR] = crypto.randomBytes(32).toString('base64');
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

    it('wires DB, KeyProvider, and all repositories together', async () => {
      const core = await openCore();
      try {
        const site = core.sites.create({
          name: 'Core Test Site',
          loginUrl: 'https://core.example.com/login',
          allowedDomains: ['core.example.com'],
          loginConfig: BASE_LOGIN_CONFIG,
        });
        core.aliases.add(site.id, 'コアテスト');
        const cred = core.credentials.set({
          siteId: site.id,
          username: 'user1',
          password: 'pass1',
        });
        core.sessionStates.save(cred.id, '{"cookies":[]}');
        core.audit.log({ actor: 'admin', action: 'setup', siteId: site.id, result: 'ok' });

        expect(core.credentials.getDecrypted(cred.id)?.password).toBe('pass1');
        expect(core.sessionStates.load(cred.id)).toBe('{"cookies":[]}');
        expect(core.authFlows.get(site.id).twoFactorType).toBe('none');
        expect(core.audit.list(5)).toHaveLength(1);
      } finally {
        core.close();
      }
    });
  });
});
