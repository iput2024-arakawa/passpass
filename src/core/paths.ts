import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function getDataDir(): string {
  const envHome = process.env.PASS_PASS_HOME;
  if (envHome && envHome.length > 0) {
    return envHome;
  }
  return path.join(os.homedir(), '.pass-pass');
}

export function ensureDataDir(): string {
  const dir = getDataDir();
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.chmodSync(dir, 0o700);
  return dir;
}

export function getDbPath(): string {
  return path.join(getDataDir(), 'pass-pass.db');
}
