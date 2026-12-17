import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { CURRENT_SCHEMA_VERSION, openDb } from '../src/core/db.js';

describe('db', () => {
  let tmpDir: string;
  let originalHomeEnv: string | undefined;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pass-pass-db-test-'));
    originalHomeEnv = process.env.PASS_PASS_HOME;
    process.env.PASS_PASS_HOME = path.join(tmpDir, 'home');
  });

  afterEach(() => {
    if (originalHomeEnv === undefined) {
      delete process.env.PASS_PASS_HOME;
    } else {
      process.env.PASS_PASS_HOME = originalHomeEnv;
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('creates all schema tables and sets user_version = 2 on :memory: DB', () => {
    const db = openDb(':memory:');
    try {
      const versionRow = db.prepare('PRAGMA user_version').get() as { user_version: number };
      expect(versionRow.user_version).toBe(CURRENT_SCHEMA_VERSION);
      expect(versionRow.user_version).toBe(2);

      const fkRow = db.prepare('PRAGMA foreign_keys').get() as { foreign_keys: number };
      expect(fkRow.foreign_keys).toBe(1);

      const tables = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .all() as Array<{ name: string }>;
      expect(tables.map((t) => t.name)).toEqual([
        'audit_logs',
        'credentials',
        'mail_accounts',
        'session_states',
        'site_aliases',
        'site_auth_flows',
        'sites',
      ]);
    } finally {
      db.close();
    }
  });

  it('enforces foreign key constraints and ON DELETE CASCADE', () => {
    const db = openDb(':memory:');
    try {
      // Inserting alias for non-existent site should fail due to foreign key constraint
      expect(() =>
        db
          .prepare(
            'INSERT INTO site_aliases (site_id, alias, alias_normalized) VALUES (?, ?, ?)',
          )
          .run(999, 'test', 'test'),
      ).toThrow();

      // Insert site + alias, then delete site -> alias should be deleted via cascade
      const now = new Date().toISOString();
      const siteRes = db
        .prepare(
          `INSERT INTO sites (name, name_normalized, login_url, allowed_domains, login_config, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          'Example',
          'example',
          'https://example.com/login',
          '["example.com"]',
          '{"usernameSelector":"#u","passwordSelector":"#p","submitSelector":"#s"}',
          now,
          now,
        );
      const siteId = Number(siteRes.lastInsertRowid);

      db.prepare(
        'INSERT INTO site_aliases (site_id, alias, alias_normalized) VALUES (?, ?, ?)',
      ).run(siteId, 'ex', 'ex');

      db.prepare('DELETE FROM sites WHERE id = ?').run(siteId);
      const remaining = db
        .prepare('SELECT COUNT(*) AS cnt FROM site_aliases WHERE site_id = ?')
        .get(siteId) as { cnt: number };
      expect(remaining.cnt).toBe(0);
    } finally {
      db.close();
    }
  });

  it('creates DB file with 0600 permissions inside 0700 data directory and preserves data on reopen', () => {
    const db1 = openDb();
    const expectedDir = path.join(tmpDir, 'home');
    const expectedDbPath = path.join(expectedDir, 'pass-pass.db');

    try {
      expect(fs.statSync(expectedDir).mode & 0o777).toBe(0o700);
      expect(fs.statSync(expectedDbPath).mode & 0o777).toBe(0o600);

      const journalRow = db1.prepare('PRAGMA journal_mode').get() as { journal_mode: string };
      expect(journalRow.journal_mode.toLowerCase()).toBe('wal');

      const busyRow = db1.prepare('PRAGMA busy_timeout').get() as { timeout: number };
      expect(busyRow.timeout).toBe(5000);

      const now = new Date().toISOString();
      db1
        .prepare(
          'INSERT INTO audit_logs (at, actor, action, site_id, result, detail) VALUES (?, ?, ?, ?, ?, ?)',
        )
        .run(now, 'admin', 'init', null, 'ok', 'initialized');
    } finally {
      db1.close();
    }

    // Reopening existing DB should not fail or lose data, and should keep 0600
    const db2 = openDb();
    try {
      const versionRow = db2.prepare('PRAGMA user_version').get() as { user_version: number };
      expect(versionRow.user_version).toBe(2);

      const countRow = db2.prepare('SELECT COUNT(*) AS cnt FROM audit_logs').get() as {
        cnt: number;
      };
      expect(countRow.cnt).toBe(1);
      expect(fs.statSync(expectedDbPath).mode & 0o777).toBe(0o600);
    } finally {
      db2.close();
    }
  });

  it('migrates a v1 DB to v2 creating mail_accounts while preserving existing data', () => {
    const v1Path = path.join(tmpDir, 'v1.db');
    const raw = new DatabaseSync(v1Path);
    try {
      raw.exec(`
        CREATE TABLE sites (
          id INTEGER PRIMARY KEY,
          name TEXT NOT NULL UNIQUE,
          name_normalized TEXT NOT NULL,
          login_url TEXT NOT NULL,
          allowed_domains TEXT NOT NULL,
          login_config TEXT NOT NULL,
          usage_policy TEXT NOT NULL DEFAULT 'normal',
          enabled INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE TABLE site_aliases (
          id INTEGER PRIMARY KEY,
          site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
          alias TEXT NOT NULL,
          alias_normalized TEXT NOT NULL,
          UNIQUE (site_id, alias_normalized)
        );
        CREATE TABLE credentials (
          id INTEGER PRIMARY KEY,
          site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
          label TEXT NOT NULL DEFAULT 'default',
          username TEXT NOT NULL,
          password_enc BLOB NOT NULL,
          totp_secret_enc BLOB,
          enabled INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          UNIQUE (site_id, label)
        );
        CREATE TABLE site_auth_flows (
          site_id INTEGER PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
          two_factor_type TEXT NOT NULL DEFAULT 'none',
          code_input_selector TEXT,
          code_submit_selector TEXT,
          mail_account TEXT,
          mail_sender TEXT,
          mail_subject_pattern TEXT,
          code_regex TEXT,
          code_ttl_seconds INTEGER NOT NULL DEFAULT 300,
          remember_device INTEGER NOT NULL DEFAULT 0,
          remember_device_selector TEXT
        );
        CREATE TABLE session_states (
          credential_id INTEGER PRIMARY KEY REFERENCES credentials(id) ON DELETE CASCADE,
          storage_state_enc BLOB NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE TABLE audit_logs (
          id INTEGER PRIMARY KEY,
          at TEXT NOT NULL,
          actor TEXT NOT NULL,
          action TEXT NOT NULL,
          site_id INTEGER,
          result TEXT NOT NULL,
          detail TEXT
        );
        PRAGMA user_version = 1;
      `);

      const now = new Date().toISOString();
      raw
        .prepare(
          `INSERT INTO sites (name, name_normalized, login_url, allowed_domains, login_config, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          'Legacy Site',
          'legacysite',
          'https://legacy.example.com/login',
          '["legacy.example.com"]',
          '{"usernameSelector":"#u","passwordSelector":"#p","submitSelector":"#s"}',
          now,
          now,
        );
    } finally {
      raw.close();
    }

    const migrated = openDb(v1Path);
    try {
      const versionRow = migrated.prepare('PRAGMA user_version').get() as { user_version: number };
      expect(versionRow.user_version).toBe(2);

      const tables = migrated
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'mail_accounts'")
        .all() as Array<{ name: string }>;
      expect(tables).toHaveLength(1);

      const existingSite = migrated
        .prepare('SELECT name FROM sites WHERE name = ?')
        .get('Legacy Site') as { name: string } | undefined;
      expect(existingSite?.name).toBe('Legacy Site');
    } finally {
      migrated.close();
    }
  });
});
