import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { decrypt, encrypt } from '../src/core/crypto.js';

describe('crypto', () => {
  const testKey = crypto.randomBytes(32);

  it('encrypts and decrypts string and Buffer round-trip for all purposes', () => {
    const secretText = 'super-secret-password-日本語-123!';
    const blobPassword = encrypt(testKey, secretText, 'password');
    expect(blobPassword[0]).toBe(0x01);
    expect(decrypt(testKey, blobPassword, 'password').toString('utf8')).toBe(secretText);

    const rawBytes = Buffer.from([0, 1, 2, 255, 128, 64]);
    const blobTotp = encrypt(testKey, rawBytes, 'totp');
    expect(decrypt(testKey, blobTotp, 'totp')).toEqual(rawBytes);

    const storageState = JSON.stringify({ cookies: [{ name: 'sid', value: 'xyz' }] });
    const blobStorage = encrypt(testKey, storageState, 'storage_state');
    expect(decrypt(testKey, blobStorage, 'storage_state').toString('utf8')).toBe(storageState);
  });

  it('fails decryption when purpose does not match AAD', () => {
    const blob = encrypt(testKey, 'my-secret-value', 'password');
    expect(() => decrypt(testKey, blob, 'totp')).toThrow('Decryption failed');
    expect(() => decrypt(testKey, blob, 'storage_state')).toThrow('Decryption failed');
  });

  it('fails decryption on tampered version, IV, auth tag, or ciphertext', () => {
    const blob = encrypt(testKey, 'my-secret-value', 'password');

    // Tamper format version
    const badVersion = Buffer.from(blob);
    badVersion[0] = 0x02;
    expect(() => decrypt(testKey, badVersion, 'password')).toThrow('Decryption failed');

    // Tamper IV
    const badIv = Buffer.from(blob);
    badIv[1] = (badIv[1] ?? 0) ^ 0xff;
    expect(() => decrypt(testKey, badIv, 'password')).toThrow('Decryption failed');

    // Tamper auth tag
    const badTag = Buffer.from(blob);
    badTag[13] = (badTag[13] ?? 0) ^ 0xff;
    expect(() => decrypt(testKey, badTag, 'password')).toThrow('Decryption failed');

    // Tamper ciphertext
    const badCipher = Buffer.from(blob);
    const lastIdx = badCipher.length - 1;
    badCipher[lastIdx] = (badCipher[lastIdx] ?? 0) ^ 0xff;
    expect(() => decrypt(testKey, badCipher, 'password')).toThrow('Decryption failed');

    // Truncated blob
    expect(() => decrypt(testKey, blob.subarray(0, 20), 'password')).toThrow('Decryption failed');
  });

  it('generates a different IV on every encryption', () => {
    const blob1 = encrypt(testKey, 'same-plaintext', 'password');
    const blob2 = encrypt(testKey, 'same-plaintext', 'password');

    const iv1 = blob1.subarray(1, 13);
    const iv2 = blob2.subarray(1, 13);
    expect(iv1.equals(iv2)).toBe(false);
    expect(blob1.equals(blob2)).toBe(false);
  });

  it('does not leak plaintext, key, or ciphertext in error messages and rejects wrong key length', () => {
    const wrongKey = crypto.randomBytes(32);
    const plaintext = 'ultra-sensitive-token-987654';
    const blob = encrypt(testKey, plaintext, 'password');

    let caughtError: Error | null = null;
    try {
      decrypt(wrongKey, blob, 'password');
    } catch (err) {
      caughtError = err as Error;
    }

    expect(caughtError).not.toBeNull();
    expect(caughtError?.message).not.toContain(plaintext);
    expect(caughtError?.message).not.toContain(testKey.toString('base64'));
    expect(caughtError?.message).not.toContain(wrongKey.toString('base64'));
    expect(caughtError?.message).not.toContain(blob.toString('hex'));

    const shortKey = crypto.randomBytes(16);
    expect(() => encrypt(shortKey, 'test', 'password')).toThrow();
    expect(() => decrypt(shortKey, blob, 'password')).toThrow();
  });
});
