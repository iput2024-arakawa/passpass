import crypto from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { decrypt, encrypt } from './crypto.js';
import { KeychainKeyProvider, MASTER_KEY_BYTES } from './keyProvider.js';

export interface ReencryptCounts {
  credentials: number;
  sessionStates: number;
  mailAccounts: number;
}

interface CredentialEncRow {
  id: number;
  password_enc: Uint8Array;
  totp_secret_enc: Uint8Array | null;
}

interface SessionStateEncRow {
  credential_id: number;
  storage_state_enc: Uint8Array;
}

interface MailAccountEncRow {
  id: number;
  client_secret_enc: Uint8Array;
  refresh_token_enc: Uint8Array;
}

/**
 * DB 内の全暗号文（credentials, session_states, mail_accounts）を
 * 単一トランザクション内で oldKey → newKey へ再暗号化する。
 * 途中で失敗した場合はロールバックされ、DB はすべて oldKey のまま維持される。
 */
export function reencryptDatabase(
  db: DatabaseSync,
  oldKey: Buffer,
  newKey: Buffer,
): ReencryptCounts {
  if (!Buffer.isBuffer(oldKey) || oldKey.length !== MASTER_KEY_BYTES) {
    throw new Error(`Old key must be ${MASTER_KEY_BYTES} bytes`);
  }
  if (!Buffer.isBuffer(newKey) || newKey.length !== MASTER_KEY_BYTES) {
    throw new Error(`New key must be ${MASTER_KEY_BYTES} bytes`);
  }

  const now = new Date().toISOString();

  db.exec('BEGIN IMMEDIATE;');
  try {
    // 1. credentials (password_enc, totp_secret_enc)
    const credRows = db
      .prepare('SELECT id, password_enc, totp_secret_enc FROM credentials')
      .all() as unknown as CredentialEncRow[];
    const updateCredStmt = db.prepare(
      'UPDATE credentials SET password_enc = ?, totp_secret_enc = ?, updated_at = ? WHERE id = ?',
    );
    for (const row of credRows) {
      const plainPassword = decrypt(oldKey, row.password_enc, 'password');
      const newPasswordEnc = encrypt(newKey, plainPassword, 'password');
      const newTotpEnc =
        row.totp_secret_enc !== null
          ? encrypt(newKey, decrypt(oldKey, row.totp_secret_enc, 'totp'), 'totp')
          : null;
      updateCredStmt.run(newPasswordEnc, newTotpEnc, now, row.id);
    }

    // 2. session_states (storage_state_enc)
    const sessionRows = db
      .prepare('SELECT credential_id, storage_state_enc FROM session_states')
      .all() as unknown as SessionStateEncRow[];
    const updateSessionStmt = db.prepare(
      'UPDATE session_states SET storage_state_enc = ?, updated_at = ? WHERE credential_id = ?',
    );
    for (const row of sessionRows) {
      const plainState = decrypt(oldKey, row.storage_state_enc, 'storage_state');
      const newStateEnc = encrypt(newKey, plainState, 'storage_state');
      updateSessionStmt.run(newStateEnc, now, row.credential_id);
    }

    // 3. mail_accounts (client_secret_enc, refresh_token_enc)
    const mailRows = db
      .prepare('SELECT id, client_secret_enc, refresh_token_enc FROM mail_accounts')
      .all() as unknown as MailAccountEncRow[];
    const updateMailStmt = db.prepare(
      'UPDATE mail_accounts SET client_secret_enc = ?, refresh_token_enc = ?, updated_at = ? WHERE id = ?',
    );
    for (const row of mailRows) {
      const plainSecret = decrypt(oldKey, row.client_secret_enc, 'mail_oauth');
      const plainRefresh = decrypt(oldKey, row.refresh_token_enc, 'mail_oauth');
      const newSecretEnc = encrypt(newKey, plainSecret, 'mail_oauth');
      const newRefreshEnc = encrypt(newKey, plainRefresh, 'mail_oauth');
      updateMailStmt.run(newSecretEnc, newRefreshEnc, now, row.id);
    }

    db.exec('COMMIT;');
    return {
      credentials: credRows.length,
      sessionStates: sessionRows.length,
      mailAccounts: mailRows.length,
    };
  } catch (err) {
    try {
      db.exec('ROLLBACK;');
    } catch {
      // Ignore rollback error
    }
    throw err;
  }
}

/**
 * macOS キーチェーンの暗号鍵を安全に入れ替える手順:
 * 1. 現行鍵を取得（未完了の pending 鍵が残っていれば先にリカバリ）。
 * 2. 新鍵を生成し、コミット前に `master-key-pending` へ保存。
 * 3. DB の全暗号文を 1 トランザクションで旧鍵→新鍵へ再暗号化してコミット。
 *    - 失敗時: DB はロールバックされ、`master-key-pending` を削除して終了。
 * 4. DB コミット成功後、`master-key` を `-U` で新鍵に上書き。
 *    - ここで中断されても `master-key-pending` が残るため、次回起動時に自動復旧する。
 * 5. `master-key-pending` を削除。
 */
export async function rotateMasterKey(
  db: DatabaseSync,
  keychainProvider: KeychainKeyProvider,
  newKeyOverride?: Buffer,
): Promise<ReencryptCounts> {
  const oldKey = await keychainProvider.getKey(db);
  const newKey = newKeyOverride ?? crypto.randomBytes(MASTER_KEY_BYTES);

  await keychainProvider.savePendingKey(newKey);

  let counts: ReencryptCounts;
  try {
    counts = reencryptDatabase(db, oldKey, newKey);
  } catch (err) {
    await keychainProvider.deletePendingKey();
    throw err;
  }

  await keychainProvider.overwriteMainKey(newKey);
  await keychainProvider.deletePendingKey();

  return counts;
}
