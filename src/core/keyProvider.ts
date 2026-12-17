import { execFile as execFileCallback } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { promisify } from 'node:util';
import { decrypt, type CryptoPurpose } from './crypto.js';
import { getDbPath } from './paths.js';

const execFileAsync = promisify(execFileCallback);

export const MASTER_KEY_BYTES = 32;
export const KEYCHAIN_SERVICE = 'pass-pass';
export const KEYCHAIN_ACCOUNT = 'master-key';
export const KEYCHAIN_PENDING_ACCOUNT = 'master-key-pending';
export const MASTER_KEY_ENV_VAR = 'PASS_PASS_MASTER_KEY';

export interface KeyProvider {
  getKey(): Promise<Buffer>;
}

export type ExecFileFn = (
  file: string,
  args: readonly string[],
) => Promise<{ stdout: string; stderr: string }>;

const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

function parseMasterKeyBase64(raw: string): Buffer {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length % 4 !== 0 || !BASE64_PATTERN.test(trimmed)) {
    throw new Error('Master key must be a valid base64-encoded 32-byte key');
  }
  const key = Buffer.from(trimmed, 'base64');
  if (key.length !== MASTER_KEY_BYTES) {
    throw new Error(`Master key must be ${MASTER_KEY_BYTES} bytes`);
  }
  return key;
}

async function defaultExecFile(
  file: string,
  args: readonly string[],
): Promise<{ stdout: string; stderr: string }> {
  const result = await execFileAsync(file, [...args], { encoding: 'utf8' });
  return { stdout: result.stdout, stderr: result.stderr };
}

function findSampleCiphertext(
  db: DatabaseSync,
): { blob: Uint8Array; purpose: CryptoPurpose } | null {
  try {
    const credRow = db
      .prepare('SELECT password_enc FROM credentials LIMIT 1')
      .get() as { password_enc: Uint8Array } | undefined;
    if (credRow?.password_enc) {
      return { blob: credRow.password_enc, purpose: 'password' };
    }
  } catch {
    // Table might not exist yet
  }

  try {
    const sessionRow = db
      .prepare('SELECT storage_state_enc FROM session_states LIMIT 1')
      .get() as { storage_state_enc: Uint8Array } | undefined;
    if (sessionRow?.storage_state_enc) {
      return { blob: sessionRow.storage_state_enc, purpose: 'storage_state' };
    }
  } catch {
    // Table might not exist yet
  }

  try {
    const mailRow = db
      .prepare('SELECT client_secret_enc FROM mail_accounts LIMIT 1')
      .get() as { client_secret_enc: Uint8Array } | undefined;
    if (mailRow?.client_secret_enc) {
      return { blob: mailRow.client_secret_enc, purpose: 'mail_oauth' };
    }
  } catch {
    // Table might not exist yet
  }

  return null;
}

function canDecryptSample(
  sample: { blob: Uint8Array; purpose: CryptoPurpose },
  key: Buffer,
): boolean {
  try {
    decrypt(key, sample.blob, sample.purpose);
    return true;
  } catch {
    return false;
  }
}

export class EnvKeyProvider implements KeyProvider {
  private cachedKey: Buffer | null = null;
  private readonly envVarName: string;

  constructor(envVarName: string = MASTER_KEY_ENV_VAR) {
    this.envVarName = envVarName;
  }

  async getKey(): Promise<Buffer> {
    if (this.cachedKey !== null) {
      return this.cachedKey;
    }
    const raw = process.env[this.envVarName];
    if (!raw || raw.trim().length === 0) {
      throw new Error(`Environment variable ${this.envVarName} is not set`);
    }
    const key = parseMasterKeyBase64(raw);
    this.cachedKey = key;
    return key;
  }
}

export interface InitKeyResult {
  created: boolean;
}

/**
 * macOS キーチェーンを用いた暗号鍵プロバイダ。
 *
 * 鍵ローテーション（rotate-key）のクラッシュ耐性手順:
 * 1. 新鍵を `master-key-pending` に保存（`add-generic-password -U`）。
 * 2. DB 内の全暗号文を 1 トランザクションで旧鍵→新鍵へ再暗号化してコミット。
 *    （失敗時は DB がロールバックされ、`master-key-pending` を削除する）
 * 3. DB コミット成功後、本鍵 `master-key` を新鍵で上書き（`add-generic-password -U`）。
 * 4. `master-key-pending` を削除。
 *
 * 起動時（`getKey`）のリカバリ手順:
 * - `master-key-pending` が残っていた場合、前回の rotate-key が途中で中断された状態。
 * - DB 内の暗号文サンプルに対して本鍵・pending 鍵のどちらで復号できるかを試す。
 *   - pending 鍵で復号できた場合: DB は既に新鍵でコミット済みなので、pending 鍵で `master-key` を上書きし、pending を削除して新鍵を返す。
 *   - 本鍵で復号できた場合（または DB に暗号文が存在しない場合）: DB は旧鍵のままなので、不要な pending を削除して本鍵を返す。
 *   - どちらでも復号できない場合: エラーを投げる。
 */
export class KeychainKeyProvider implements KeyProvider {
  private cachedKey: Buffer | null = null;
  private readonly execFileFn: ExecFileFn;

  constructor(execFileFn: ExecFileFn = defaultExecFile) {
    this.execFileFn = execFileFn;
  }

  private async findAccountKey(account: string): Promise<Buffer | null> {
    let stdout: string;
    try {
      const result = await this.execFileFn('security', [
        'find-generic-password',
        '-s',
        KEYCHAIN_SERVICE,
        '-a',
        account,
        '-w',
      ]);
      stdout = result.stdout;
    } catch {
      return null;
    }
    return parseMasterKeyBase64(stdout);
  }

  async savePendingKey(key: Buffer): Promise<void> {
    if (!Buffer.isBuffer(key) || key.length !== MASTER_KEY_BYTES) {
      throw new Error(`Master key must be ${MASTER_KEY_BYTES} bytes`);
    }
    const encoded = key.toString('base64');
    try {
      await this.execFileFn('security', [
        'add-generic-password',
        '-s',
        KEYCHAIN_SERVICE,
        '-a',
        KEYCHAIN_PENDING_ACCOUNT,
        '-w',
        encoded,
        '-U',
      ]);
    } catch {
      throw new Error('Failed to store pending master key in macOS Keychain');
    }
  }

  async overwriteMainKey(key: Buffer): Promise<void> {
    if (!Buffer.isBuffer(key) || key.length !== MASTER_KEY_BYTES) {
      throw new Error(`Master key must be ${MASTER_KEY_BYTES} bytes`);
    }
    const encoded = key.toString('base64');
    try {
      await this.execFileFn('security', [
        'add-generic-password',
        '-s',
        KEYCHAIN_SERVICE,
        '-a',
        KEYCHAIN_ACCOUNT,
        '-w',
        encoded,
        '-U',
      ]);
    } catch {
      throw new Error('Failed to update master key in macOS Keychain');
    }
    this.cachedKey = key;
  }

  async deletePendingKey(): Promise<void> {
    try {
      await this.execFileFn('security', [
        'delete-generic-password',
        '-s',
        KEYCHAIN_SERVICE,
        '-a',
        KEYCHAIN_PENDING_ACCOUNT,
      ]);
    } catch {
      // Ignore if pending key is already absent
    }
  }

  private inspectSampleFromDb(
    db?: DatabaseSync,
  ): { blob: Uint8Array; purpose: CryptoPurpose } | null {
    if (db) {
      return findSampleCiphertext(db);
    }
    const dbPath = getDbPath();
    if (!fs.existsSync(dbPath)) {
      return null;
    }
    let tempDb: DatabaseSync | null = null;
    try {
      tempDb = new DatabaseSync(dbPath, { readOnly: true });
      return findSampleCiphertext(tempDb);
    } catch {
      return null;
    } finally {
      try {
        tempDb?.close();
      } catch {
        // Ignore close error
      }
    }
  }

  async getKey(db?: DatabaseSync): Promise<Buffer> {
    if (this.cachedKey !== null) {
      return this.cachedKey;
    }

    let mainStdout: string;
    try {
      const result = await this.execFileFn('security', [
        'find-generic-password',
        '-s',
        KEYCHAIN_SERVICE,
        '-a',
        KEYCHAIN_ACCOUNT,
        '-w',
      ]);
      mainStdout = result.stdout;
    } catch {
      throw new Error('Failed to retrieve master key from macOS Keychain');
    }
    const mainKey = parseMasterKeyBase64(mainStdout);

    // Check whether a leftover pending key from an interrupted rotate-key exists
    const pendingKey = await this.findAccountKey(KEYCHAIN_PENDING_ACCOUNT);
    if (pendingKey === null) {
      this.cachedKey = mainKey;
      return mainKey;
    }

    if (pendingKey.equals(mainKey)) {
      await this.deletePendingKey();
      this.cachedKey = mainKey;
      return mainKey;
    }

    const sample = this.inspectSampleFromDb(db);
    if (sample === null) {
      // No encrypted rows in DB: keep main key and clean up stale pending key
      await this.deletePendingKey();
      this.cachedKey = mainKey;
      return mainKey;
    }

    if (canDecryptSample(sample, pendingKey)) {
      // DB was committed with pendingKey; promote pendingKey to main and clean up pending
      await this.overwriteMainKey(pendingKey);
      await this.deletePendingKey();
      this.cachedKey = pendingKey;
      return pendingKey;
    }

    if (canDecryptSample(sample, mainKey)) {
      // DB remained on mainKey; discard stale pendingKey
      await this.deletePendingKey();
      this.cachedKey = mainKey;
      return mainKey;
    }

    throw new Error('Keychain recovery failed: neither master key nor pending key can decrypt DB');
  }

  async initKey(): Promise<InitKeyResult> {
    let existingStdout: string | null = null;
    try {
      const result = await this.execFileFn('security', [
        'find-generic-password',
        '-s',
        KEYCHAIN_SERVICE,
        '-a',
        KEYCHAIN_ACCOUNT,
        '-w',
      ]);
      existingStdout = result.stdout;
    } catch {
      existingStdout = null;
    }

    if (existingStdout !== null) {
      this.cachedKey = parseMasterKeyBase64(existingStdout);
      return { created: false };
    }

    const newKey = crypto.randomBytes(MASTER_KEY_BYTES);
    const encoded = newKey.toString('base64');
    try {
      await this.execFileFn('security', [
        'add-generic-password',
        '-s',
        KEYCHAIN_SERVICE,
        '-a',
        KEYCHAIN_ACCOUNT,
        '-w',
        encoded,
      ]);
    } catch {
      throw new Error('Failed to store master key in macOS Keychain');
    }

    this.cachedKey = newKey;
    return { created: true };
  }
}

export function createKeyProvider(): KeyProvider {
  const envVal = process.env[MASTER_KEY_ENV_VAR];
  if (envVal !== undefined && envVal.length > 0) {
    return new EnvKeyProvider();
  }
  return new KeychainKeyProvider();
}
