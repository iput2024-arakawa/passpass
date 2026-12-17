import type { Command } from 'commander';
import {
  KeychainKeyProvider,
  MASTER_KEY_ENV_VAR,
  getDbPath,
  openCore,
} from '../../core/index.js';
import type { CliIo } from '../io.js';

export function registerInitCommand(program: Command, io: CliIo): void {
  program
    .command('init')
    .description('Initialize master key and database')
    .action(async () => {
      const envKey = process.env[MASTER_KEY_ENV_VAR];
      if (envKey !== undefined && envKey.length > 0) {
        const core = await openCore();
        try {
          core.audit.log({
            actor: 'admin',
            action: 'init',
            result: 'ok',
            detail: 'initialized using env master key',
          });
        } finally {
          core.close();
        }
        io.stdout(
          `${MASTER_KEY_ENV_VAR} is set; skipped macOS Keychain initialization.\nDatabase initialized at ${getDbPath()}\n`,
        );
        return;
      }

      const keychainProvider = new KeychainKeyProvider();
      const { created } = await keychainProvider.initKey();
      const core = await openCore({ keyProvider: keychainProvider });
      try {
        core.audit.log({
          actor: 'admin',
          action: 'init',
          result: 'ok',
          detail: created ? 'created keychain master key' : 'reused existing keychain master key',
        });
      } finally {
        core.close();
      }

      const keyMsg = created
        ? 'Created new master key in macOS Keychain.'
        : 'Master key already exists in macOS Keychain (kept existing key).';
      io.stdout(`${keyMsg}\nDatabase initialized at ${getDbPath()}\n`);
    });
}
