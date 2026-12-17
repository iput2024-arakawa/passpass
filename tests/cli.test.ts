import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { main, type CliIo } from '../src/cli/index.js';
import { MASTER_KEY_ENV_VAR, getDbPath, openCore } from '../src/core/index.js';

interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

interface MockIoOptions {
  secrets?: string[];
  lines?: string[];
  stdin?: string;
}

function createMockIo(options: MockIoOptions = {}): {
  io: CliIo;
  getStdout(): string;
  getStderr(): string;
  prompts: string[];
} {
  let stdoutBuf = '';
  let stderrBuf = '';
  const secretsQueue = [...(options.secrets ?? [])];
  const linesQueue = [...(options.lines ?? [])];
  const prompts: string[] = [];

  const io: CliIo = {
    stdout(text: string): void {
      stdoutBuf += text;
    },
    stderr(text: string): void {
      stderrBuf += text;
    },
    async readSecret(prompt: string): Promise<string> {
      prompts.push(prompt);
      const next = secretsQueue.shift();
      if (next === undefined) {
        throw new Error('No mock secret left');
      }
      return next;
    },
    async readLine(prompt: string): Promise<string> {
      prompts.push(prompt);
      const next = linesQueue.shift();
      if (next === undefined) {
        throw new Error('No mock line left');
      }
      return next;
    },
    async readStdin(): Promise<string> {
      return options.stdin ?? '';
    },
  };

  return {
    io,
    getStdout: () => stdoutBuf,
    getStderr: () => stderrBuf,
    prompts,
  };
}

async function runCli(args: string[], options: MockIoOptions = {}): Promise<RunResult> {
  const mock = createMockIo(options);
  const code = await main(['node', 'pass-pass', ...args], mock.io);
  return {
    code,
    stdout: mock.getStdout(),
    stderr: mock.getStderr(),
  };
}

describe('CLI', () => {
  let tmpDir: string;
  let originalHomeEnv: string | undefined;
  let originalMasterKey: string | undefined;
  let originalDebug: string | undefined;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pass-pass-cli-test-'));
    originalHomeEnv = process.env.PASS_PASS_HOME;
    originalMasterKey = process.env[MASTER_KEY_ENV_VAR];
    originalDebug = process.env.PASS_PASS_DEBUG;

    process.env.PASS_PASS_HOME = path.join(tmpDir, 'home');
    process.env[MASTER_KEY_ENV_VAR] = crypto.randomBytes(32).toString('base64');
    delete process.env.PASS_PASS_DEBUG;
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
    if (originalDebug === undefined) {
      delete process.env.PASS_PASS_DEBUG;
    } else {
      process.env.PASS_PASS_DEBUG = originalDebug;
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('init respects PASS_PASS_MASTER_KEY without touching Keychain and creates DB', async () => {
    const res = await runCli(['init']);
    expect(res.code).toBe(0);
    expect(res.stderr).toBe('');
    expect(res.stdout).toContain(MASTER_KEY_ENV_VAR);
    expect(fs.existsSync(getDbPath())).toBe(true);
  });

  it('supports site add -> list -> show -> update (merging loginConfig) -> disable / enable', async () => {
    const addRes = await runCli([
      'site',
      'add',
      '--name',
      'Example Bank',
      '--login-url',
      'https://login.example.com/auth',
      '--allowed-domain',
      'example.com',
      '--allowed-domain',
      'auth.example.com',
      '--username-selector',
      '#user',
      '--password-selector',
      '#pass',
      '--submit-selector',
      '#submit',
      '--success-selector',
      '.welcome',
      '--policy',
      'read_only',
    ]);
    expect(addRes.code).toBe(0);
    expect(addRes.stdout).toContain('1');
    expect(addRes.stdout).toContain('Example Bank');

    // list (table & json)
    const listTable = await runCli(['site', 'list']);
    expect(listTable.code).toBe(0);
    expect(listTable.stdout).toContain('Example Bank');
    expect(listTable.stdout).toContain('read_only');

    const listJson = await runCli(['site', 'list', '--json']);
    expect(listJson.code).toBe(0);
    const listed = JSON.parse(listJson.stdout) as Array<{
      id: number;
      name: string;
      usagePolicy: string;
      enabled: boolean;
    }>;
    expect(listed).toHaveLength(1);
    expect(listed[0]?.name).toBe('Example Bank');
    expect(listed[0]?.usagePolicy).toBe('read_only');

    // show
    const showRes = await runCli(['site', 'show', '1']);
    expect(showRes.code).toBe(0);
    expect(showRes.stdout).toContain('#user');
    expect(showRes.stdout).toContain('.welcome');

    // update only submitSelector & successUrlPattern -> existing selectors must be preserved
    const updateRes = await runCli([
      'site',
      'update',
      '1',
      '--submit-selector',
      'button.login',
      '--success-url-pattern',
      '^https://example\\.com/home',
    ]);
    expect(updateRes.code).toBe(0);

    const showJsonAfterUpdate = await runCli(['site', 'show', '1', '--json']);
    expect(showJsonAfterUpdate.code).toBe(0);
    const shown = JSON.parse(showJsonAfterUpdate.stdout) as {
      site: {
        loginConfig: {
          usernameSelector: string;
          passwordSelector: string;
          submitSelector: string;
          successSelector?: string;
          successUrlPattern?: string;
        };
      };
    };
    expect(shown.site.loginConfig).toEqual({
      usernameSelector: '#user',
      passwordSelector: '#pass',
      submitSelector: 'button.login',
      successSelector: '.welcome',
      successUrlPattern: '^https://example\\.com/home',
    });

    // disable -> hidden from `site list`, visible with `--all`
    const disableRes = await runCli(['site', 'disable', '1']);
    expect(disableRes.code).toBe(0);

    const listAfterDisable = await runCli(['site', 'list', '--json']);
    expect(JSON.parse(listAfterDisable.stdout)).toEqual([]);

    const listAllAfterDisable = await runCli(['site', 'list', '--all', '--json']);
    const allItems = JSON.parse(listAllAfterDisable.stdout) as Array<{
      id: number;
      enabled: boolean;
    }>;
    expect(allItems).toHaveLength(1);
    expect(allItems[0]?.enabled).toBe(false);

    // enable -> visible again
    const enableRes = await runCli(['site', 'enable', '1']);
    expect(enableRes.code).toBe(0);
    const listAfterEnable = await runCli(['site', 'list', '--json']);
    expect(JSON.parse(listAfterEnable.stdout)).toHaveLength(1);
  });

  it('rejects conflicting alias add without --force and allows with --force warning', async () => {
    await runCli([
      'site',
      'add',
      '--name',
      '楽天銀行',
      '--login-url',
      'https://rakuten.example.com/login',
      '--allowed-domain',
      'rakuten.example.com',
      '--username-selector',
      '#u',
      '--password-selector',
      '#p',
      '--submit-selector',
      '#s',
    ]);
    await runCli([
      'site',
      'add',
      '--name',
      'みずほ銀行',
      '--login-url',
      'https://mizuho.example.com/login',
      '--allowed-domain',
      'mizuho.example.com',
      '--username-selector',
      '#u',
      '--password-selector',
      '#p',
      '--submit-selector',
      '#s',
    ]);

    // Add non-conflicting alias to site 2
    const okAdd = await runCli(['alias', 'add', '2', 'Mizuho Bank']);
    expect(okAdd.code).toBe(0);

    // Conflict with site 2 canonical name -> rejected without --force
    const conflictName = await runCli(['alias', 'add', '1', 'ミズホ銀行']);
    expect(conflictName.code).toBe(1);
    expect(conflictName.stderr).toContain('みずほ銀行');
    expect(conflictName.stderr).toContain('正式名称');
    expect(conflictName.stderr.trim().split('\n')).toHaveLength(1);

    // Confirm it was NOT added
    const list1 = await runCli(['alias', 'list', '1']);
    expect(list1.code).toBe(0);
    expect(list1.stdout).not.toContain('ミズホ銀行');

    // Conflict with site 2 alias -> rejected without --force
    const conflictAlias = await runCli(['alias', 'add', '1', 'mizuho-bank']);
    expect(conflictAlias.code).toBe(1);
    expect(conflictAlias.stderr).toContain('みずほ銀行');
    expect(conflictAlias.stderr).toContain('別名');

    // With --force -> prints warning to stderr and adds alias
    const forced = await runCli(['alias', 'add', '1', 'ミズホ銀行', '--force']);
    expect(forced.code).toBe(0);
    expect(forced.stderr).toContain('みずほ銀行');
    expect(forced.stdout).toContain('ミズホ銀行');

    const list1After = await runCli(['alias', 'list', '1']);
    expect(list1After.stdout).toContain('ミズホ銀行');

    // Remove alias
    const removed = await runCli(['alias', 'remove', '1', 'ミズホ銀行']);
    expect(removed.code).toBe(0);
    const list1Final = await runCli(['alias', 'list', '1']);
    expect(list1Final.stdout).not.toContain('ミズホ銀行');
  });

  it('handles credential set via --password-stdin + --totp and interactive readSecret without leaking secrets', async () => {
    await runCli([
      'site',
      'add',
      '--name',
      'Secret Site',
      '--login-url',
      'https://secret.example.com/login',
      '--allowed-domain',
      'secret.example.com',
      '--username-selector',
      '#u',
      '--password-selector',
      '#p',
      '--submit-selector',
      '#s',
    ]);

    const secretPassword = 'UltraSecretPassword_98765!';
    const secretTotp = 'JBSWY3DPEHPK3PXP';

    // --password-stdin with --totp
    const setRes = await runCli(
      [
        'credential',
        'set',
        '1',
        '--label',
        'work',
        '--username',
        'alice@secret.example.com',
        '--totp',
        '--password-stdin',
      ],
      { stdin: `${secretPassword}\n${secretTotp}\n` },
    );
    expect(setRes.code).toBe(0);
    expect(setRes.stdout).not.toContain(secretPassword);
    expect(setRes.stdout).not.toContain(secretTotp);
    expect(setRes.stderr).not.toContain(secretPassword);
    expect(setRes.stderr).not.toContain(secretTotp);

    // credential list (table and json) never contains password or TOTP secret
    const listTable = await runCli(['credential', 'list', '1']);
    expect(listTable.code).toBe(0);
    expect(listTable.stdout).toContain('work');
    expect(listTable.stdout).toContain('alice@secret.example.com');
    expect(listTable.stdout).not.toContain(secretPassword);
    expect(listTable.stdout).not.toContain(secretTotp);

    const listJson = await runCli(['credential', 'list', '1', '--json']);
    expect(listJson.code).toBe(0);
    expect(listJson.stdout).not.toContain(secretPassword);
    expect(listJson.stdout).not.toContain(secretTotp);

    // site show also never contains password or TOTP secret
    const showRes = await runCli(['site', 'show', '1', '--json']);
    expect(showRes.code).toBe(0);
    expect(showRes.stdout).not.toContain(secretPassword);
    expect(showRes.stdout).not.toContain(secretTotp);

    // Verify stored encrypted values decrypt properly via core
    const core = await openCore();
    try {
      const dec = core.credentials.getDecrypted(1);
      expect(dec?.password).toBe(secretPassword);
      expect(dec?.totpSecret).toBe(secretTotp);
    } finally {
      core.close();
    }

    // Interactive readSecret mismatch fails without leaking input
    const mismatchPassword = 'MismatchSecretValue_111';
    const mismatchRes = await runCli(
      ['credential', 'set', '1', '--label', 'personal', '--username', 'bob'],
      { secrets: [mismatchPassword, 'DifferentPassword_222'] },
    );
    expect(mismatchRes.code).toBe(1);
    expect(mismatchRes.stderr).toContain('match');
    expect(mismatchRes.stderr).not.toContain(mismatchPassword);
    expect(mismatchRes.stderr).not.toContain('DifferentPassword_222');

    // Interactive readSecret matching succeeds
    const interactivePass = 'InteractivePass_333!';
    const interactiveTotp = 'MZXW6YTBOI======';
    const matchRes = await runCli(
      ['credential', 'set', '1', '--label', 'personal', '--username', 'bob', '--totp'],
      { secrets: [interactivePass, interactivePass, interactiveTotp] },
    );
    expect(matchRes.code).toBe(0);
    expect(matchRes.stdout).not.toContain(interactivePass);
    expect(matchRes.stdout).not.toContain(interactiveTotp);

    // Invalid TOTP secret is rejected before saving
    const badTotpRes = await runCli(
      ['credential', 'set', '1', '--label', 'badtotp', '--username', 'bob', '--totp', '--password-stdin'],
      { stdin: 'valid-pass\nnot-a-valid-totp-secret!!!\n' },
    );
    expect(badTotpRes.code).toBe(1);
    expect(badTotpRes.stderr).not.toContain('not-a-valid-totp-secret!!!');

    // No CLI option for passing password on command line
    const illegalFlagRes = await runCli([
      'credential',
      'set',
      '1',
      '--username',
      'bob',
      '--password',
      'nope',
    ]);
    expect(illegalFlagRes.code).toBe(1);

    // credential disable / enable
    const disRes = await runCli(['credential', 'disable', '1']);
    expect(disRes.code).toBe(0);
    const enRes = await runCli(['credential', 'enable', '1']);
    expect(enRes.code).toBe(0);

    // Audit log must never contain password or TOTP secret
    const auditRes = await runCli(['audit', 'list', '--json']);
    expect(auditRes.code).toBe(0);
    expect(auditRes.stdout).not.toContain(secretPassword);
    expect(auditRes.stdout).not.toContain(secretTotp);
    expect(auditRes.stdout).not.toContain(interactivePass);
    expect(auditRes.stdout).not.toContain(interactiveTotp);
  });

  it('merges twofactor set across calls, handles remember-device flags, and rejects missing required fields', async () => {
    await runCli([
      'site',
      'add',
      '--name',
      '2FA CLI Site',
      '--login-url',
      'https://tf.example.com/login',
      '--allowed-domain',
      'tf.example.com',
      '--username-selector',
      '#u',
      '--password-selector',
      '#p',
      '--submit-selector',
      '#s',
    ]);

    // Missing required codeInputSelector / codeSubmitSelector -> error with readable field name and no stack trace
    const missingReq = await runCli(['twofactor', 'set', '1', '--type', 'totp']);
    expect(missingReq.code).toBe(1);
    expect(missingReq.stderr).toContain('codeInputSelector');
    expect(missingReq.stderr).not.toContain('\n    at ');
    expect(missingReq.stderr.trim().split('\n')).toHaveLength(1);

    // First call sets totp selectors + code-ttl + remember-device
    const first = await runCli([
      'twofactor',
      'set',
      '1',
      '--type',
      'totp',
      '--code-input-selector',
      '#otp',
      '--code-submit-selector',
      '#verify',
      '--code-ttl',
      '180',
      '--remember-device',
      '#trust',
    ]);
    expect(first.code).toBe(0);

    // Register mail account before referencing it with --mail-account
    const setupCore = await openCore();
    try {
      setupCore.mailAccounts.upsertGmail({
        name: 'me@example.com',
        clientId: 'client-id-1',
        clientSecret: 'client-secret-1',
        refreshToken: 'refresh-token-1',
      });
    } finally {
      setupCore.close();
    }

    // Specifying a nonexistent --mail-account must fail
    const badMailAcc = await runCli([
      'twofactor',
      'set',
      '1',
      '--type',
      'email_code_server',
      '--mail-account',
      'nonexistent@example.com',
      '--mail-sender',
      'noreply@tf.example.com',
      '--code-regex',
      '\\b(\\d{6})\\b',
    ]);
    expect(badMailAcc.code).toBe(1);
    expect(badMailAcc.stderr).toContain('nonexistent@example.com');

    // Second call upgrades to email_code_server adding mail fields -> keeps #otp, #verify, 180, #trust!
    const second = await runCli([
      'twofactor',
      'set',
      '1',
      '--type',
      'email_code_server',
      '--mail-account',
      'me@example.com',
      '--mail-sender',
      'noreply@tf.example.com',
      '--mail-subject',
      'Verification Code',
      '--code-regex',
      '\\b(\\d{6})\\b',
    ]);
    expect(second.code).toBe(0);

    const showJson1 = await runCli(['twofactor', 'show', '1', '--json']);
    expect(showJson1.code).toBe(0);
    expect(JSON.parse(showJson1.stdout)).toEqual({
      siteId: 1,
      twoFactorType: 'email_code_server',
      codeInputSelector: '#otp',
      codeSubmitSelector: '#verify',
      mailAccount: 'me@example.com',
      mailSender: 'noreply@tf.example.com',
      mailSubjectPattern: 'Verification Code',
      codeRegex: '\\b(\\d{6})\\b',
      codeTtlSeconds: 180,
      rememberDevice: true,
      rememberDeviceSelector: '#trust',
    });

    // Third call disables remember-device with --no-remember-device while preserving other fields
    const third = await runCli([
      'twofactor',
      'set',
      '1',
      '--type',
      'email_code_server',
      '--no-remember-device',
    ]);
    expect(third.code).toBe(0);

    const showJson2 = await runCli(['twofactor', 'show', '1', '--json']);
    const parsed2 = JSON.parse(showJson2.stdout) as {
      rememberDevice: boolean;
      rememberDeviceSelector: string | null;
      codeInputSelector: string | null;
      mailAccount: string | null;
    };
    expect(parsed2.rememberDevice).toBe(false);
    expect(parsed2.rememberDeviceSelector).toBeNull();
    expect(parsed2.codeInputSelector).toBe('#otp');
    expect(parsed2.mailAccount).toBe('me@example.com');

    // Table show output
    const showTable = await runCli(['twofactor', 'show', '1']);
    expect(showTable.code).toBe(0);
    expect(showTable.stdout).toContain('email_code_server');
  });

  it('returns exit code 1 with error message for nonexistent siteId and credentialId', async () => {
    const cases: string[][] = [
      ['site', 'show', '999'],
      ['site', 'update', '999', '--name', 'Ghost'],
      ['site', 'disable', '999'],
      ['site', 'enable', '999'],
      ['alias', 'add', '999', 'ghost'],
      ['alias', 'remove', '999', 'ghost'],
      ['alias', 'list', '999'],
      ['credential', 'list', '999'],
      ['credential', 'disable', '999'],
      ['credential', 'enable', '999'],
      ['twofactor', 'show', '999'],
      ['twofactor', 'set', '999', '--type', 'none'],
    ];

    for (const args of cases) {
      const res = await runCli(args);
      expect(res.code).toBe(1);
      expect(res.stderr.trim().length).toBeGreaterThan(0);
      expect(res.stderr.trim().split('\n')).toHaveLength(1);
    }
  });

  it('records admin operations in audit logs and lists them newest-first with limit', async () => {
    await runCli([
      'site',
      'add',
      '--name',
      'Audit Site',
      '--login-url',
      'https://audit.example.com/login',
      '--allowed-domain',
      'audit.example.com',
      '--username-selector',
      '#u',
      '--password-selector',
      '#p',
      '--submit-selector',
      '#s',
    ]);
    await runCli(['alias', 'add', '1', 'オーディット']);
    await runCli(
      ['credential', 'set', '1', '--username', 'auditor', '--password-stdin'],
      { stdin: 'audit-pass\n' },
    );
    await runCli(['site', 'disable', '1']);

    const auditJson = await runCli(['audit', 'list', '--limit', '3', '--json']);
    expect(auditJson.code).toBe(0);
    const entries = JSON.parse(auditJson.stdout) as Array<{
      actor: string;
      action: string;
      siteId: number | null;
      result: string;
    }>;
    expect(entries).toHaveLength(3);
    expect(entries.every((e) => e.actor === 'admin')).toBe(true);
    expect(entries.map((e) => e.action)).toEqual([
      'site.disable',
      'credential.set',
      'alias.add',
    ]);

    const auditTable = await runCli(['audit', 'list']);
    expect(auditTable.code).toBe(0);
    expect(auditTable.stdout).toContain('site.add');
    expect(auditTable.stdout).toContain('admin');
  });

  it('supports mail list (name and provider only) and mail remove with audit logging', async () => {
    const core = await openCore();
    const secretVal = 'super-secret-oauth-client-secret';
    const refreshVal = 'super-secret-oauth-refresh-token';
    try {
      core.mailAccounts.upsertGmail({
        name: 'personal-gmail',
        clientId: 'client-123',
        clientSecret: secretVal,
        refreshToken: refreshVal,
      });
    } finally {
      core.close();
    }

    const listRes = await runCli(['mail', 'list']);
    expect(listRes.code).toBe(0);
    expect(listRes.stdout).toContain('personal-gmail');
    expect(listRes.stdout).toContain('gmail');
    expect(listRes.stdout).not.toContain('client-123');
    expect(listRes.stdout).not.toContain(secretVal);
    expect(listRes.stdout).not.toContain(refreshVal);

    const rmRes = await runCli(['mail', 'remove', 'personal-gmail']);
    expect(rmRes.code).toBe(0);

    const rmMissing = await runCli(['mail', 'remove', 'personal-gmail']);
    expect(rmMissing.code).toBe(1);

    const audits = await runCli(['audit', 'list', '--json']);
    expect(audits.stdout).toContain('mail.remove');
    expect(audits.stdout).not.toContain(secretVal);
    expect(audits.stdout).not.toContain(refreshVal);
  });
});
