import crypto from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  EnvKeyProvider,
  KEYCHAIN_ACCOUNT,
  KEYCHAIN_SERVICE,
  KeychainKeyProvider,
  MASTER_KEY_ENV_VAR,
  createKeyProvider,
  type ExecFileFn,
} from '../src/core/keyProvider.js';

describe('keyProvider', () => {
  let originalMasterKey: string | undefined;

  beforeEach(() => {
    originalMasterKey = process.env[MASTER_KEY_ENV_VAR];
  });

  afterEach(() => {
    if (originalMasterKey === undefined) {
      delete process.env[MASTER_KEY_ENV_VAR];
    } else {
      process.env[MASTER_KEY_ENV_VAR] = originalMasterKey;
    }
  });

  describe('EnvKeyProvider', () => {
    it('loads a valid 32-byte base64 key', async () => {
      const key = crypto.randomBytes(32);
      process.env[MASTER_KEY_ENV_VAR] = key.toString('base64');

      const provider = new EnvKeyProvider();
      const loaded = await provider.getKey();
      expect(loaded).toEqual(key);
      expect(loaded.length).toBe(32);
    });

    it('rejects missing, invalid base64, or wrong-length keys without leaking key material', async () => {
      delete process.env[MASTER_KEY_ENV_VAR];
      await expect(new EnvKeyProvider().getKey()).rejects.toThrow();

      const shortKey = crypto.randomBytes(16).toString('base64');
      process.env[MASTER_KEY_ENV_VAR] = shortKey;
      await expect(new EnvKeyProvider().getKey()).rejects.toThrow('32 bytes');

      const longKey = crypto.randomBytes(64).toString('base64');
      process.env[MASTER_KEY_ENV_VAR] = longKey;
      try {
        await new EnvKeyProvider().getKey();
        expect.unreachable('should have thrown');
      } catch (err) {
        const message = (err as Error).message;
        expect(message).toContain('32 bytes');
        expect(message).not.toContain(longKey);
      }

      process.env[MASTER_KEY_ENV_VAR] = 'not!valid@base64#chars$$';
      await expect(new EnvKeyProvider().getKey()).rejects.toThrow();
    });
  });

  describe('KeychainKeyProvider', () => {
    it('reads key via security find-generic-password', async () => {
      const key = crypto.randomBytes(32);
      const calls: Array<{ file: string; args: readonly string[] }> = [];

      const mockExec: ExecFileFn = async (file, args) => {
        calls.push({ file, args });
        if (args.includes(KEYCHAIN_ACCOUNT)) {
          return { stdout: `${key.toString('base64')}\n`, stderr: '' };
        }
        throw new Error('item not found');
      };

      const provider = new KeychainKeyProvider(mockExec);
      const loaded = await provider.getKey();

      expect(loaded).toEqual(key);
      expect(calls[0]).toEqual({
        file: 'security',
        args: [
          'find-generic-password',
          '-s',
          KEYCHAIN_SERVICE,
          '-a',
          KEYCHAIN_ACCOUNT,
          '-w',
        ],
      });

      // Cached on second call (no additional security invocations)
      const countAfterFirst = calls.length;
      const cached = await provider.getKey();
      expect(cached).toEqual(key);
      expect(calls).toHaveLength(countAfterFirst);
    });

    it('initKey creates a 32-byte key when not found and does not overwrite when already present', async () => {
      let storedBase64: string | null = null;
      const calls: Array<{ file: string; args: readonly string[] }> = [];

      const mockExec: ExecFileFn = async (file, args) => {
        calls.push({ file, args });
        const subcommand = args[0];
        if (subcommand === 'find-generic-password') {
          if (storedBase64 === null) {
            throw new Error('The specified item could not be found in the keychain.');
          }
          return { stdout: `${storedBase64}\n`, stderr: '' };
        }
        if (subcommand === 'add-generic-password') {
          const wIdx = args.indexOf('-w');
          storedBase64 = args[wIdx + 1] ?? null;
          return { stdout: '', stderr: '' };
        }
        throw new Error(`Unexpected subcommand: ${subcommand}`);
      };

      const provider1 = new KeychainKeyProvider(mockExec);
      const firstInit = await provider1.initKey();
      expect(firstInit).toEqual({ created: true });
      expect(storedBase64).not.toBeNull();
      const firstKey = Buffer.from(storedBase64!, 'base64');
      expect(firstKey.length).toBe(32);

      // Verify add-generic-password was called without -U
      const addCall = calls.find((c) => c.args[0] === 'add-generic-password');
      expect(addCall).toBeDefined();
      expect(addCall?.file).toBe('security');
      expect(addCall?.args).not.toContain('-U');

      // Second init with fresh provider should find existing key and NOT overwrite
      const callsBeforeSecondInit = calls.length;
      const provider2 = new KeychainKeyProvider(mockExec);
      const secondInit = await provider2.initKey();
      expect(secondInit).toEqual({ created: false });

      const newCalls = calls.slice(callsBeforeSecondInit);
      expect(newCalls.some((c) => c.args[0] === 'add-generic-password')).toBe(false);
      expect(Buffer.from(storedBase64!, 'base64')).toEqual(firstKey);
      expect(await provider2.getKey()).toEqual(firstKey);
    });

    it('sanitizes errors from security command so key material is never leaked', async () => {
      const mockExec: ExecFileFn = async (_file, args) => {
        if (args[0] === 'find-generic-password') {
          throw new Error('not found');
        }
        // Simulate Node execFile error including command arguments
        throw new Error(`Command failed: security ${args.join(' ')}`);
      };

      const provider = new KeychainKeyProvider(mockExec);
      try {
        await provider.initKey();
        expect.unreachable('should have thrown');
      } catch (err) {
        const message = (err as Error).message;
        expect(message).toBe('Failed to store master key in macOS Keychain');
        expect(message).not.toContain('-w');
      }
    });

    it('rejects keychain key that is not 32 bytes', async () => {
      const mockExec: ExecFileFn = async () => ({
        stdout: crypto.randomBytes(16).toString('base64'),
        stderr: '',
      });

      const provider = new KeychainKeyProvider(mockExec);
      await expect(provider.getKey()).rejects.toThrow('32 bytes');
    });
  });

  describe('createKeyProvider', () => {
    it('returns EnvKeyProvider when PASS_PASS_MASTER_KEY is set and KeychainKeyProvider otherwise', () => {
      process.env[MASTER_KEY_ENV_VAR] = crypto.randomBytes(32).toString('base64');
      expect(createKeyProvider()).toBeInstanceOf(EnvKeyProvider);

      delete process.env[MASTER_KEY_ENV_VAR];
      expect(createKeyProvider()).toBeInstanceOf(KeychainKeyProvider);
    });
  });
});
