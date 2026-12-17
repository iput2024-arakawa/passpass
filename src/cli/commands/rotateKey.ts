import type { Command } from 'commander';
import {
  KeychainKeyProvider,
  MASTER_KEY_ENV_VAR,
  createAuditRepo,
  openDb,
  rotateMasterKey,
} from '../../core/index.js';
import type { CliIo } from '../io.js';

interface RotateKeyOptions {
  yes?: boolean;
}

export function registerRotateKeyCommand(
  program: Command,
  io: CliIo,
  keychainProviderOverride?: KeychainKeyProvider,
): void {
  program
    .command('rotate-key')
    .description('Rotate the master encryption key in macOS Keychain and re-encrypt the database')
    .option('--yes', 'Skip interactive confirmation prompt')
    .action(async (opts: RotateKeyOptions) => {
      const envKey = process.env[MASTER_KEY_ENV_VAR];
      if (envKey !== undefined && envKey.length > 0) {
        throw new Error(
          `${MASTER_KEY_ENV_VAR} 環境変数が設定されているため rotate-key は実行できません（macOS キーチェーン使用時のみ実行可能です）`,
        );
      }

      if (!opts.yes) {
        const answer = (
          await io.readLine(
            '実行前に MCP サーバー（Claude Code など）と pass-pass web を停止してください。暗号鍵を入れ替えます。続行するには yes と入力してください: ',
          )
        ).trim();
        if (answer !== 'yes') {
          throw new Error('鍵の入れ替えをキャンセルしました');
        }
      }

      const provider = keychainProviderOverride ?? new KeychainKeyProvider();
      const db = openDb();
      try {
        const counts = await rotateMasterKey(db, provider);
        const audit = createAuditRepo(db);
        audit.log({
          actor: 'admin',
          action: 'rotate_key',
          result: 'ok',
          detail: `reencrypted credentials=${counts.credentials} sessions=${counts.sessionStates} mail_accounts=${counts.mailAccounts}`,
        });
        io.stdout(
          `Rotated master key successfully (credentials: ${counts.credentials}, sessions: ${counts.sessionStates}, mail_accounts: ${counts.mailAccounts}).\n`,
        );
      } finally {
        db.close();
      }
    });
}
