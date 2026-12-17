import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { main, type CliIo } from '../src/cli/index.js';
import {
  MASTER_KEY_ENV_VAR,
  createAliasesRepo,
  createSitesRepo,
  openCore,
  openDb,
  resolveSite,
  type LoginConfig,
} from '../src/core/index.js';

const BASE_LOGIN_CONFIG: LoginConfig = {
  usernameSelector: '#u',
  passwordSelector: '#p',
  submitSelector: '#s',
};

describe('resolveSite', () => {
  it('resolves exact matches by canonical name or alias across fullwidth, hiragana, katakana, and case', () => {
    const db = openDb(':memory:');
    try {
      const sites = createSitesRepo(db);
      const aliases = createAliasesRepo(db);

      const yucho = sites.create({
        name: 'ゆうちょ銀行',
        loginUrl: 'https://yucho.example.com/login',
        allowedDomains: ['yucho.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      aliases.add(yucho.id, 'ゆうちょ');
      aliases.add(yucho.id, 'JP Bank');

      // Exact match on canonical name
      const byName = resolveSite(db, 'ユウチョ銀行');
      expect(byName.status).toBe('single');
      expect(byName.candidates).toEqual([
        {
          siteId: yucho.id,
          name: 'ゆうちょ銀行',
          aliases: ['ゆうちょ', 'JP Bank'],
          loginUrl: 'https://yucho.example.com/login',
        },
      ]);
      expect(byName.suggestions).toEqual([]);

      // Exact match on alias with Katakana / halfwidth Katakana / fullwidth ASCII
      expect(resolveSite(db, 'ユウチョ').status).toBe('single');
      expect(resolveSite(db, 'ﾕｳﾁｮ').status).toBe('single');
      expect(resolveSite(db, 'ＪＰ　ｂａｎｋ').status).toBe('single');
    } finally {
      db.close();
    }
  });

  it('returns multiple in siteId ascending order when two sites share an alias, and deduplicates same site', () => {
    const db = openDb(':memory:');
    try {
      const sites = createSitesRepo(db);
      const aliases = createAliasesRepo(db);

      const s1 = sites.create({
        name: '楽天銀行（個人）',
        loginUrl: 'https://personal.rakuten.example/login',
        allowedDomains: ['personal.rakuten.example'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      const s2 = sites.create({
        name: '楽天銀行（法人）',
        loginUrl: 'https://corp.rakuten.example/login',
        allowedDomains: ['corp.rakuten.example'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      aliases.add(s1.id, '楽天');
      aliases.add(s2.id, '楽天');

      const result = resolveSite(db, '楽天');
      expect(result.status).toBe('multiple');
      expect(result.candidates.map((c) => c.siteId)).toEqual([s1.id, s2.id]);
      expect(result.suggestions).toEqual([]);

      // Deduplication when both canonical name and alias match the same site
      const s3 = sites.create({
        name: 'Example Portal',
        loginUrl: 'https://portal.example.com/login',
        allowedDomains: ['portal.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      aliases.add(s3.id, 'example-portal');

      const dedup = resolveSite(db, 'EXAMPLE PORTAL');
      expect(dedup.status).toBe('single');
      expect(dedup.candidates).toHaveLength(1);
      expect(dedup.candidates[0]?.siteId).toBe(s3.id);
    } finally {
      db.close();
    }
  });

  it('prefers exact match over partial matches', () => {
    const db = openDb(':memory:');
    try {
      const sites = createSitesRepo(db);

      const exact = sites.create({
        name: 'GitHub',
        loginUrl: 'https://github.example.com/login',
        allowedDomains: ['github.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      sites.create({
        name: 'GitHub Enterprise',
        loginUrl: 'https://ghe.example.com/login',
        allowedDomains: ['ghe.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });

      const res = resolveSite(db, 'github');
      expect(res.status).toBe('single');
      expect(res.candidates.map((c) => c.siteId)).toEqual([exact.id]);
    } finally {
      db.close();
    }
  });

  it('matches partially in both directions when query is >= 2 chars, and skips partial match for 1-char query', () => {
    const db = openDb(':memory:');
    try {
      const sites = createSitesRepo(db);
      const aliases = createAliasesRepo(db);

      const s1 = sites.create({
        name: 'Amazon Web Services',
        loginUrl: 'https://aws.example.com/login',
        allowedDomains: ['aws.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      aliases.add(s1.id, 'AWS');

      // query is substring of canonical name
      const res1 = resolveSite(db, 'amazon');
      expect(res1.status).toBe('single');
      expect(res1.candidates[0]?.siteId).toBe(s1.id);

      // alias/name is substring of query
      const res2 = resolveSite(db, 'AWSコンソール');
      expect(res2.status).toBe('single');
      expect(res2.candidates[0]?.siteId).toBe(s1.id);

      // 1-char query does NOT trigger partial match
      const singleChar = resolveSite(db, 'a');
      expect(singleChar.status).toBe('none');
      expect(singleChar.candidates).toEqual([]);

      // 1-char alias does NOT match a longer query via partial match (only via exact match)
      const shortAliasSite = sites.create({
        name: 'Short Alias Site',
        loginUrl: 'https://short.example.com/login',
        allowedDomains: ['short.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      aliases.add(shortAliasSite.id, 'あ');

      const longQuery = resolveSite(db, 'あいうえお');
      expect(longQuery.status).toBe('none');
      expect(longQuery.candidates).toEqual([]);

      const exactShort = resolveSite(db, 'あ');
      expect(exactShort.status).toBe('single');
      expect(exactShort.candidates[0]?.siteId).toBe(shortAliasSite.id);
    } finally {
      db.close();
    }
  });

  it('excludes disabled sites (enabled = 0) but includes enabled sites with usage_policy = disabled', () => {
    const db = openDb(':memory:');
    try {
      const sites = createSitesRepo(db);

      const disabledSite = sites.create({
        name: 'Old Bank',
        loginUrl: 'https://old.example.com/login',
        allowedDomains: ['old.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
        enabled: false,
      });

      const policyDisabled = sites.create({
        name: 'Locked Bank',
        loginUrl: 'https://locked.example.com/login',
        allowedDomains: ['locked.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
        usagePolicy: 'disabled',
      });

      const disabledRes = resolveSite(db, 'Old Bank');
      expect(disabledRes.status).toBe('none');
      expect(disabledRes.candidates).toEqual([]);
      expect(disabledRes.suggestions.map((s) => s.siteId)).not.toContain(disabledSite.id);
      expect(disabledSite.enabled).toBe(false);

      const res = resolveSite(db, 'Locked Bank');
      expect(res.status).toBe('single');
      expect(res.candidates[0]?.siteId).toBe(policyDisabled.id);
    } finally {
      db.close();
    }
  });

  it('returns up to 5 suggestions sorted by similarity >= 0.5 when no match is found', () => {
    const db = openDb(':memory:');
    try {
      const sites = createSitesRepo(db);

      // Query will be "abcdefg" (length 7)
      // Distance 1 -> similarity 6/7 (~0.857)
      const sBest = sites.create({
        name: 'abcdefx',
        loginUrl: 'https://s1.example.com/login',
        allowedDomains: ['s1.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      // Distance 2 -> similarity 5/7 (~0.714)
      const s2 = sites.create({
        name: 'abcdexy',
        loginUrl: 'https://s2.example.com/login',
        allowedDomains: ['s2.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      // Distance 3 -> similarity 4/7 (~0.571) x4 sites (so total >= 0.5 is 6 sites -> capped at 5)
      const s3 = sites.create({
        name: 'abcdxyz',
        loginUrl: 'https://s3.example.com/login',
        allowedDomains: ['s3.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      const s4 = sites.create({
        name: 'abcdxyw',
        loginUrl: 'https://s4.example.com/login',
        allowedDomains: ['s4.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      const s5 = sites.create({
        name: 'abcdxyv',
        loginUrl: 'https://s5.example.com/login',
        allowedDomains: ['s5.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      const s6 = sites.create({
        name: 'abcdxyu',
        loginUrl: 'https://s6.example.com/login',
        allowedDomains: ['s6.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });
      // Far site (distance 7 -> similarity 0) must NOT appear
      const sFar = sites.create({
        name: 'zzzzzzz',
        loginUrl: 'https://far.example.com/login',
        allowedDomains: ['far.example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });

      const res = resolveSite(db, 'abcdefg');
      expect(res.status).toBe('none');
      expect(res.candidates).toEqual([]);
      expect(res.suggestions).toHaveLength(5);
      expect(res.suggestions.map((c) => c.siteId)).toEqual([
        sBest.id,
        s2.id,
        s3.id,
        s4.id,
        s5.id,
      ]);
      expect(res.suggestions.map((c) => c.siteId)).not.toContain(s6.id);
      expect(res.suggestions.map((c) => c.siteId)).not.toContain(sFar.id);
    } finally {
      db.close();
    }
  });

  it('returns none with empty candidates and suggestions for empty or punctuation-only queries', () => {
    const db = openDb(':memory:');
    try {
      const sites = createSitesRepo(db);
      sites.create({
        name: 'Example',
        loginUrl: 'https://example.com/login',
        allowedDomains: ['example.com'],
        loginConfig: BASE_LOGIN_CONFIG,
      });

      for (const q of ['', '   ', '!!!---...', '　（）・']) {
        expect(resolveSite(db, q)).toEqual({
          status: 'none',
          candidates: [],
          suggestions: [],
        });
      }
    } finally {
      db.close();
    }
  });

  describe('Core.resolve and CLI resolve command', () => {
    let tmpDir: string;
    let originalHomeEnv: string | undefined;
    let originalMasterKey: string | undefined;

    beforeEach(() => {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pass-pass-resolve-cli-test-'));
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

    async function runCli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
      let stdout = '';
      let stderr = '';
      const io: CliIo = {
        stdout(text) {
          stdout += text;
        },
        stderr(text) {
          stderr += text;
        },
        async readSecret() {
          throw new Error('not expected');
        },
        async readLine() {
          throw new Error('not expected');
        },
        async readStdin() {
          return '';
        },
      };
      const code = await main(['node', 'pass-pass', ...args], io);
      return { code, stdout, stderr };
    }

    it('exposes core.resolve() and CLI resolve [--json] without creating audit logs', async () => {
      const core = await openCore();
      try {
        const site = core.sites.create({
          name: 'ゆうちょ銀行',
          loginUrl: 'https://yucho.example.com/login',
          allowedDomains: ['yucho.example.com'],
          loginConfig: BASE_LOGIN_CONFIG,
        });
        core.aliases.add(site.id, 'ゆうちょ');

        const coreRes = core.resolve('ﾕｳﾁｮ');
        expect(coreRes.status).toBe('single');
        expect(coreRes.candidates[0]?.siteId).toBe(site.id);
      } finally {
        core.close();
      }

      const cliJson = await runCli(['resolve', 'ﾕｳﾁｮ', '--json']);
      expect(cliJson.code).toBe(0);
      expect(cliJson.stderr).toBe('');
      const parsed = JSON.parse(cliJson.stdout) as {
        status: string;
        candidates: Array<{ name: string }>;
      };
      expect(parsed.status).toBe('single');
      expect(parsed.candidates[0]?.name).toBe('ゆうちょ銀行');

      const cliTable = await runCli(['resolve', 'ユウチョ']);
      expect(cliTable.code).toBe(0);
      expect(cliTable.stdout).toContain('Status: single');
      expect(cliTable.stdout).toContain('ゆうちょ銀行');

      // Audit logs remain empty because resolve does not write audit logs
      const coreCheck = await openCore();
      try {
        expect(coreCheck.audit.list(10)).toEqual([]);
      } finally {
        coreCheck.close();
      }
    });
  });
});
