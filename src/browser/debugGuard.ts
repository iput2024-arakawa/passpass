export function checkPlaywrightDebugEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
): string | null {
  const pwDebug = env.PWDEBUG;
  if (pwDebug !== undefined && pwDebug.trim().length > 0) {
    return 'PWDEBUG 環境変数が設定されているため起動できません（パスワード等がログに出力されるおそれがあります）';
  }

  const debug = env.DEBUG;
  if (debug !== undefined && debug.toLowerCase().includes('pw:')) {
    return 'DEBUG 環境変数に pw: が含まれているため起動できません（パスワード等がログに出力されるおそれがあります）';
  }

  return null;
}

export function assertSafePlaywrightEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
): void {
  const reason = checkPlaywrightDebugEnv(env);
  if (reason !== null) {
    throw new Error(reason);
  }
}
