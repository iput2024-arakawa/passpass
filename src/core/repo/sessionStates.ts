import type { DatabaseSync } from 'node:sqlite';
import { decrypt, encrypt } from '../crypto.js';
import { MASTER_KEY_BYTES } from '../keyProvider.js';

export interface SessionStatesRepo {
  save(credentialId: number, storageStateJson: string): void;
  load(credentialId: number): string | null;
  remove(credentialId: number): boolean;
}

interface SessionStateRow {
  storage_state_enc: Uint8Array;
}

export function createSessionStatesRepo(db: DatabaseSync, key: Buffer): SessionStatesRepo {
  if (!Buffer.isBuffer(key) || key.length !== MASTER_KEY_BYTES) {
    throw new Error(`Encryption key must be ${MASTER_KEY_BYTES} bytes`);
  }

  const upsertStmt = db.prepare(`
    INSERT INTO session_states (credential_id, storage_state_enc, updated_at)
    VALUES (?, ?, ?)
    ON CONFLICT(credential_id) DO UPDATE SET
      storage_state_enc = excluded.storage_state_enc,
      updated_at = excluded.updated_at
  `);

  const loadStmt = db.prepare(`
    SELECT storage_state_enc
    FROM session_states
    WHERE credential_id = ?
  `);

  const removeStmt = db.prepare(`
    DELETE FROM session_states
    WHERE credential_id = ?
  `);

  return {
    save(credentialId: number, storageStateJson: string): void {
      const encrypted = encrypt(key, storageStateJson, 'storage_state');
      const now = new Date().toISOString();
      upsertStmt.run(credentialId, encrypted, now);
    },

    load(credentialId: number): string | null {
      const row = loadStmt.get(credentialId) as SessionStateRow | undefined;
      if (!row) {
        return null;
      }
      try {
        return decrypt(key, row.storage_state_enc, 'storage_state').toString('utf8');
      } catch {
        removeStmt.run(credentialId);
        return null;
      }
    },

    remove(credentialId: number): boolean {
      const result = removeStmt.run(credentialId);
      return result.changes > 0;
    },
  };
}
