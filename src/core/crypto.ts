import crypto from 'node:crypto';

const KEY_BYTES = 32;

export type CryptoPurpose = 'password' | 'totp' | 'storage_state' | 'mail_oauth';

const VALID_PURPOSES: ReadonlySet<string> = new Set<CryptoPurpose>([
  'password',
  'totp',
  'storage_state',
  'mail_oauth',
]);

const FORMAT_VERSION = 0x01;
const IV_BYTES = 12;
const AUTH_TAG_BYTES = 16;
const MIN_BLOB_BYTES = 1 + IV_BYTES + AUTH_TAG_BYTES;

function assertValidKey(key: Buffer): void {
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) {
    throw new Error(`Encryption key must be ${KEY_BYTES} bytes`);
  }
}

function assertValidPurpose(purpose: CryptoPurpose): void {
  if (!VALID_PURPOSES.has(purpose)) {
    throw new Error('Invalid encryption purpose');
  }
}

function buildAad(purpose: CryptoPurpose): Buffer {
  return Buffer.from(`pass-pass:v1:${purpose}`, 'utf8');
}

export function encrypt(
  key: Buffer,
  plaintext: Buffer | string,
  purpose: CryptoPurpose,
): Buffer {
  assertValidKey(key);
  assertValidPurpose(purpose);

  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(buildAad(purpose));

  const input = typeof plaintext === 'string' ? Buffer.from(plaintext, 'utf8') : plaintext;
  const ciphertext = Buffer.concat([cipher.update(input), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return Buffer.concat([Buffer.from([FORMAT_VERSION]), iv, authTag, ciphertext]);
}

export function decrypt(
  key: Buffer,
  blob: Buffer | Uint8Array,
  purpose: CryptoPurpose,
): Buffer {
  assertValidKey(key);
  assertValidPurpose(purpose);

  const buf = Buffer.isBuffer(blob)
    ? blob
    : Buffer.from(blob.buffer, blob.byteOffset, blob.byteLength);

  if (buf.length < MIN_BLOB_BYTES) {
    throw new Error('Decryption failed');
  }

  if (buf[0] !== FORMAT_VERSION) {
    throw new Error('Decryption failed');
  }

  const iv = buf.subarray(1, 1 + IV_BYTES);
  const authTag = buf.subarray(1 + IV_BYTES, 1 + IV_BYTES + AUTH_TAG_BYTES);
  const ciphertext = buf.subarray(1 + IV_BYTES + AUTH_TAG_BYTES);

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(buildAad(purpose));
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error('Decryption failed');
  }
}
