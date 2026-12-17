import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ensureDataDir, getDataDir, getDbPath } from '../src/core/paths.js';

describe('paths', () => {
  let tmpRoot: string;
  let originalHomeEnv: string | undefined;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'pass-pass-paths-test-'));
    originalHomeEnv = process.env.PASS_PASS_HOME;
  });

  afterEach(() => {
    if (originalHomeEnv === undefined) {
      delete process.env.PASS_PASS_HOME;
    } else {
      process.env.PASS_PASS_HOME = originalHomeEnv;
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('uses PASS_PASS_HOME when set and falls back to ~/.pass-pass when unset', () => {
    const customDir = path.join(tmpRoot, 'custom-home');
    process.env.PASS_PASS_HOME = customDir;
    expect(getDataDir()).toBe(customDir);
    expect(getDbPath()).toBe(path.join(customDir, 'pass-pass.db'));

    delete process.env.PASS_PASS_HOME;
    expect(getDataDir()).toBe(path.join(os.homedir(), '.pass-pass'));
    expect(getDbPath()).toBe(path.join(os.homedir(), '.pass-pass', 'pass-pass.db'));
  });

  it('creates data directory with 0700 permissions and fixes permissions if it already exists', () => {
    const targetDir = path.join(tmpRoot, 'data-dir');
    process.env.PASS_PASS_HOME = targetDir;

    const created = ensureDataDir();
    expect(created).toBe(targetDir);
    expect(fs.statSync(targetDir).mode & 0o777).toBe(0o700);

    // Loosen permissions and ensure ensureDataDir tightens them back to 0700
    fs.chmodSync(targetDir, 0o755);
    expect(fs.statSync(targetDir).mode & 0o777).toBe(0o755);

    ensureDataDir();
    expect(fs.statSync(targetDir).mode & 0o777).toBe(0o700);
  });
});
