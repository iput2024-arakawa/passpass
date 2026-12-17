import type { DatabaseSync } from 'node:sqlite';
import { decrypt, encrypt } from '../crypto.js';
import { MASTER_KEY_BYTES } from '../keyProvider.js';

export type MailProvider = 'gmail';

export interface MailAccountSummary {
  id: number;
  name: string;
  provider: MailProvider;
  clientId: string;
  createdAt: string;
  updatedAt: string;
}

export interface DecryptedMailAccount extends MailAccountSummary {
  clientSecret: string;
  refreshToken: string;
}

export interface UpsertGmailInput {
  name: string;
  clientId: string;
  clientSecret: string;
  refreshToken: string;
}

export interface MailAccountsRepo {
  upsertGmail(input: UpsertGmailInput): MailAccountSummary;
  list(): MailAccountSummary[];
  getDecrypted(name: string): DecryptedMailAccount | null;
  remove(name: string): boolean;
}

interface MailAccountSummaryRow {
  id: number;
  name: string;
  provider: string;
  client_id: string;
  created_at: string;
  updated_at: string;
}

interface MailAccountFullRow extends MailAccountSummaryRow {
  client_secret_enc: Uint8Array;
  refresh_token_enc: Uint8Array;
}

function parseProvider(raw: string): MailProvider {
  if (raw !== 'gmail') {
    throw new Error(`Unsupported mail provider: ${raw}`);
  }
  return raw;
}

function mapSummaryRow(row: MailAccountSummaryRow): MailAccountSummary {
  return {
    id: row.id,
    name: row.name,
    provider: parseProvider(row.provider),
    clientId: row.client_id,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function createMailAccountsRepo(db: DatabaseSync, key: Buffer): MailAccountsRepo {
  if (!Buffer.isBuffer(key) || key.length !== MASTER_KEY_BYTES) {
    throw new Error(`Encryption key must be ${MASTER_KEY_BYTES} bytes`);
  }

  const upsertStmt = db.prepare(`
    INSERT INTO mail_accounts (
      name,
      provider,
      client_id,
      client_secret_enc,
      refresh_token_enc,
      created_at,
      updated_at
    ) VALUES (?, 'gmail', ?, ?, ?, ?, ?)
    ON CONFLICT(name) DO UPDATE SET
      provider = excluded.provider,
      client_id = excluded.client_id,
      client_secret_enc = excluded.client_secret_enc,
      refresh_token_enc = excluded.refresh_token_enc,
      updated_at = excluded.updated_at
  `);

  const getSummaryByNameStmt = db.prepare(`
    SELECT id, name, provider, client_id, created_at, updated_at
    FROM mail_accounts
    WHERE name = ?
  `);

  const listStmt = db.prepare(`
    SELECT id, name, provider, client_id, created_at, updated_at
    FROM mail_accounts
    ORDER BY id ASC
  `);

  const getFullByNameStmt = db.prepare(`
    SELECT
      id,
      name,
      provider,
      client_id,
      client_secret_enc,
      refresh_token_enc,
      created_at,
      updated_at
    FROM mail_accounts
    WHERE name = ?
  `);

  const deleteByNameStmt = db.prepare(`
    DELETE FROM mail_accounts
    WHERE name = ?
  `);

  return {
    upsertGmail(input: UpsertGmailInput): MailAccountSummary {
      const name = input.name.trim();
      const clientId = input.clientId.trim();
      if (name.length === 0) {
        throw new Error('Mail account name must not be empty');
      }
      if (clientId.length === 0) {
        throw new Error('OAuth client_id must not be empty');
      }
      if (input.clientSecret.length === 0) {
        throw new Error('OAuth client_secret must not be empty');
      }
      if (input.refreshToken.length === 0) {
        throw new Error('OAuth refresh_token must not be empty');
      }

      const clientSecretEnc = encrypt(key, input.clientSecret, 'mail_oauth');
      const refreshTokenEnc = encrypt(key, input.refreshToken, 'mail_oauth');
      const now = new Date().toISOString();

      upsertStmt.run(name, clientId, clientSecretEnc, refreshTokenEnc, now, now);

      const row = getSummaryByNameStmt.get(name) as MailAccountSummaryRow | undefined;
      if (!row) {
        throw new Error('Failed to load saved mail account');
      }
      return mapSummaryRow(row);
    },

    list(): MailAccountSummary[] {
      const rows = listStmt.all() as unknown as MailAccountSummaryRow[];
      return rows.map(mapSummaryRow);
    },

    getDecrypted(name: string): DecryptedMailAccount | null {
      const row = getFullByNameStmt.get(name) as MailAccountFullRow | undefined;
      if (!row) {
        return null;
      }
      const clientSecret = decrypt(key, row.client_secret_enc, 'mail_oauth').toString('utf8');
      const refreshToken = decrypt(key, row.refresh_token_enc, 'mail_oauth').toString('utf8');
      return {
        ...mapSummaryRow(row),
        clientSecret,
        refreshToken,
      };
    },

    remove(name: string): boolean {
      const result = deleteByNameStmt.run(name);
      return result.changes > 0;
    },
  };
}
