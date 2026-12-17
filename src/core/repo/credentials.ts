import type { DatabaseSync } from 'node:sqlite';
import { decrypt, encrypt } from '../crypto.js';
import { MASTER_KEY_BYTES } from '../keyProvider.js';

export interface CredentialSummary {
  id: number;
  siteId: number;
  label: string;
  username: string;
  hasTotp: boolean;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface DecryptedCredential extends CredentialSummary {
  password: string;
  totpSecret: string | null;
}

export interface SetCredentialInput {
  siteId: number;
  label?: string;
  username: string;
  password: string;
  totpSecret?: string | null;
  enabled?: boolean;
}

export interface ListCredentialsOptions {
  enabledOnly?: boolean;
}

export interface CredentialsRepo {
  set(input: SetCredentialInput): CredentialSummary;
  listBySite(siteId: number, options?: ListCredentialsOptions): CredentialSummary[];
  getDecrypted(id: number): DecryptedCredential | null;
  setEnabled(id: number, enabled: boolean): CredentialSummary;
}

interface CredentialSummaryRow {
  id: number;
  site_id: number;
  label: string;
  username: string;
  has_totp: number;
  enabled: number;
  created_at: string;
  updated_at: string;
}

interface CredentialFullRow {
  id: number;
  site_id: number;
  label: string;
  username: string;
  password_enc: Uint8Array;
  totp_secret_enc: Uint8Array | null;
  enabled: number;
  created_at: string;
  updated_at: string;
}

interface ExistingCredentialRow {
  id: number;
  totp_secret_enc: Uint8Array | null;
  enabled: number;
}

function mapSummaryRow(row: CredentialSummaryRow): CredentialSummary {
  return {
    id: row.id,
    siteId: row.site_id,
    label: row.label,
    username: row.username,
    hasTotp: row.has_totp === 1,
    enabled: row.enabled === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function createCredentialsRepo(db: DatabaseSync, key: Buffer): CredentialsRepo {
  if (!Buffer.isBuffer(key) || key.length !== MASTER_KEY_BYTES) {
    throw new Error(`Encryption key must be ${MASTER_KEY_BYTES} bytes`);
  }

  const findExistingStmt = db.prepare(`
    SELECT id, totp_secret_enc, enabled
    FROM credentials
    WHERE site_id = ? AND label = ?
  `);

  const insertStmt = db.prepare(`
    INSERT INTO credentials (
      site_id,
      label,
      username,
      password_enc,
      totp_secret_enc,
      enabled,
      created_at,
      updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const updateStmt = db.prepare(`
    UPDATE credentials
    SET
      username = ?,
      password_enc = ?,
      totp_secret_enc = ?,
      enabled = ?,
      updated_at = ?
    WHERE id = ?
  `);

  const getSummaryByIdStmt = db.prepare(`
    SELECT
      id,
      site_id,
      label,
      username,
      CASE WHEN totp_secret_enc IS NOT NULL THEN 1 ELSE 0 END AS has_totp,
      enabled,
      created_at,
      updated_at
    FROM credentials
    WHERE id = ?
  `);

  const listAllBySiteStmt = db.prepare(`
    SELECT
      id,
      site_id,
      label,
      username,
      CASE WHEN totp_secret_enc IS NOT NULL THEN 1 ELSE 0 END AS has_totp,
      enabled,
      created_at,
      updated_at
    FROM credentials
    WHERE site_id = ?
    ORDER BY id ASC
  `);

  const listEnabledBySiteStmt = db.prepare(`
    SELECT
      id,
      site_id,
      label,
      username,
      CASE WHEN totp_secret_enc IS NOT NULL THEN 1 ELSE 0 END AS has_totp,
      enabled,
      created_at,
      updated_at
    FROM credentials
    WHERE site_id = ? AND enabled = 1
    ORDER BY id ASC
  `);

  const getFullByIdStmt = db.prepare(`
    SELECT
      id,
      site_id,
      label,
      username,
      password_enc,
      totp_secret_enc,
      enabled,
      created_at,
      updated_at
    FROM credentials
    WHERE id = ?
  `);

  const setEnabledStmt = db.prepare(`
    UPDATE credentials
    SET enabled = ?, updated_at = ?
    WHERE id = ?
  `);

  function getSummaryById(id: number): CredentialSummary {
    const row = getSummaryByIdStmt.get(id) as CredentialSummaryRow | undefined;
    if (!row) {
      throw new Error(`Credential not found: ${id}`);
    }
    return mapSummaryRow(row);
  }

  return {
    set(input: SetCredentialInput): CredentialSummary {
      const label = input.label ?? 'default';
      if (label.trim().length === 0) {
        throw new Error('Credential label must not be empty');
      }
      if (input.username.length === 0) {
        throw new Error('Credential username must not be empty');
      }
      if (input.password.length === 0) {
        throw new Error('Credential password must not be empty');
      }

      const passwordEnc = encrypt(key, input.password, 'password');
      const now = new Date().toISOString();

      const existing = findExistingStmt.get(input.siteId, label) as
        | ExistingCredentialRow
        | undefined;

      if (existing) {
        let totpSecretEnc: Buffer | Uint8Array | null;
        if (input.totpSecret === undefined) {
          totpSecretEnc = existing.totp_secret_enc;
        } else if (input.totpSecret === null || input.totpSecret === '') {
          totpSecretEnc = null;
        } else {
          totpSecretEnc = encrypt(key, input.totpSecret, 'totp');
        }

        const enabledVal = input.enabled === undefined ? existing.enabled : input.enabled ? 1 : 0;

        updateStmt.run(
          input.username,
          passwordEnc,
          totpSecretEnc,
          enabledVal,
          now,
          existing.id,
        );
        return getSummaryById(existing.id);
      }

      const totpSecretEnc =
        input.totpSecret !== undefined && input.totpSecret !== null && input.totpSecret !== ''
          ? encrypt(key, input.totpSecret, 'totp')
          : null;
      const enabledVal = (input.enabled ?? true) ? 1 : 0;

      const result = insertStmt.run(
        input.siteId,
        label,
        input.username,
        passwordEnc,
        totpSecretEnc,
        enabledVal,
        now,
        now,
      );

      return getSummaryById(Number(result.lastInsertRowid));
    },

    listBySite(siteId: number, options: ListCredentialsOptions = {}): CredentialSummary[] {
      const stmt = options.enabledOnly ? listEnabledBySiteStmt : listAllBySiteStmt;
      const rows = stmt.all(siteId) as unknown as CredentialSummaryRow[];
      return rows.map(mapSummaryRow);
    },

    getDecrypted(id: number): DecryptedCredential | null {
      const row = getFullByIdStmt.get(id) as CredentialFullRow | undefined;
      if (!row) {
        return null;
      }

      const password = decrypt(key, row.password_enc, 'password').toString('utf8');
      const totpSecret =
        row.totp_secret_enc !== null
          ? decrypt(key, row.totp_secret_enc, 'totp').toString('utf8')
          : null;

      return {
        id: row.id,
        siteId: row.site_id,
        label: row.label,
        username: row.username,
        hasTotp: row.totp_secret_enc !== null,
        enabled: row.enabled === 1,
        createdAt: row.created_at,
        updatedAt: row.updated_at,
        password,
        totpSecret,
      };
    },

    setEnabled(id: number, enabled: boolean): CredentialSummary {
      const now = new Date().toISOString();
      const result = setEnabledStmt.run(enabled ? 1 : 0, now, id);
      if (result.changes === 0) {
        throw new Error(`Credential not found: ${id}`);
      }
      return getSummaryById(id);
    },
  };
}
