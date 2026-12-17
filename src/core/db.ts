import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { ensureDataDir, getDbPath } from './paths.js';

export const CURRENT_SCHEMA_VERSION = 2;

const SCHEMA_V1_SQL = `
CREATE TABLE sites (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  name_normalized TEXT NOT NULL,
  login_url TEXT NOT NULL,
  allowed_domains TEXT NOT NULL,
  login_config TEXT NOT NULL,
  usage_policy TEXT NOT NULL DEFAULT 'normal'
    CHECK (usage_policy IN ('normal','read_only','confirm','disabled')),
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
  two_factor_type TEXT NOT NULL DEFAULT 'none'
    CHECK (two_factor_type IN ('none','email_code_ai','email_code_server','totp','sms_code','push','manual')),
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
  actor TEXT NOT NULL CHECK (actor IN ('ai','admin')),
  action TEXT NOT NULL,
  site_id INTEGER,
  result TEXT NOT NULL,
  detail TEXT
);
`;

const SCHEMA_V2_SQL = `
CREATE TABLE mail_accounts (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  provider TEXT NOT NULL CHECK (provider IN ('gmail')),
  client_id TEXT NOT NULL,
  client_secret_enc BLOB NOT NULL,
  refresh_token_enc BLOB NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
`;

function ensureDbFilePermissions(dbPath: string): void {
  const parentDir = path.dirname(dbPath);
  if (!fs.existsSync(parentDir)) {
    fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
  }
  if (!fs.existsSync(dbPath)) {
    const fd = fs.openSync(dbPath, 'a', 0o600);
    fs.closeSync(fd);
  }
  fs.chmodSync(dbPath, 0o600);
}

export function openDb(dbPath?: string): DatabaseSync {
  let targetPath: string;
  if (dbPath === undefined) {
    ensureDataDir();
    targetPath = getDbPath();
  } else {
    targetPath = dbPath;
  }

  if (targetPath !== ':memory:') {
    ensureDbFilePermissions(targetPath);
  }

  const db = new DatabaseSync(targetPath);
  try {
    if (targetPath !== ':memory:') {
      db.exec('PRAGMA busy_timeout = 5000;');
      db.exec('PRAGMA journal_mode = WAL;');
    }
    db.exec('PRAGMA foreign_keys = ON;');

    const row = db.prepare('PRAGMA user_version').get() as
      | { user_version: number }
      | undefined;
    let version = row?.user_version ?? 0;

    if (version > CURRENT_SCHEMA_VERSION) {
      throw new Error(`Unsupported database schema version: ${version}`);
    }

    if (version < 1) {
      db.exec('BEGIN;');
      try {
        db.exec(SCHEMA_V1_SQL);
        db.exec('PRAGMA user_version = 1;');
        db.exec('COMMIT;');
        version = 1;
      } catch (err) {
        db.exec('ROLLBACK;');
        throw err;
      }
    }

    if (version < 2) {
      db.exec('BEGIN;');
      try {
        db.exec(SCHEMA_V2_SQL);
        db.exec('PRAGMA user_version = 2;');
        db.exec('COMMIT;');
        version = 2;
      } catch (err) {
        db.exec('ROLLBACK;');
        throw err;
      }
    }

    if (targetPath !== ':memory:') {
      fs.chmodSync(targetPath, 0o600);
    }

    return db;
  } catch (err) {
    db.close();
    throw err;
  }
}
