import type { Command } from 'commander';
import { runGmailOAuthLoopback } from '../../twofactor/mail/gmailOAuth.js';
import { formatTable, withCore } from '../helpers.js';
import type { CliIo } from '../io.js';

interface MailAddGmailOptions {
  clientId: string;
}

export function registerMailCommands(program: Command, io: CliIo): void {
  const mailCmd = program.command('mail').description('Manage mail accounts for 2FA code retrieval');

  mailCmd
    .command('add-gmail')
    .description('Register or update a Gmail account via OAuth loopback flow')
    .argument('<name>', 'Account name referenced by twofactor --mail-account')
    .requiredOption('--client-id <id>', 'Google OAuth client ID')
    .action(async (name: string, opts: MailAddGmailOptions) => {
      const trimmedName = name.trim();
      if (trimmedName.length === 0) {
        throw new Error('Mail account name must not be empty');
      }

      const clientSecret = await io.readSecret('Client secret: ');
      if (clientSecret.length === 0) {
        throw new Error('Client secret must not be empty');
      }

      const { refreshToken } = await runGmailOAuthLoopback({
        clientId: opts.clientId,
        clientSecret,
        onAuthUrl: (url) => {
          io.stdout(`ブラウザで認可画面を開きます。自動で開かない場合は次の URL を開いてください:\n${url}\n`);
        },
      });

      await withCore((core) => {
        const saved = core.mailAccounts.upsertGmail({
          name: trimmedName,
          clientId: opts.clientId,
          clientSecret,
          refreshToken,
        });
        core.audit.log({
          actor: 'admin',
          action: 'mail.add_gmail',
          result: 'ok',
          detail: `saved gmail account "${saved.name}"`,
        });
        io.stdout(`Saved mail account "${saved.name}" (${saved.provider})\n`);
      });
    });

  mailCmd
    .command('list')
    .description('List registered mail accounts')
    .action(async () => {
      await withCore((core) => {
        const accounts = core.mailAccounts.list();
        if (accounts.length === 0) {
          io.stdout('(no mail accounts)\n');
          return;
        }
        const table = formatTable(
          ['NAME', 'PROVIDER'],
          accounts.map((a) => [a.name, a.provider]),
        );
        io.stdout(table);
      });
    });

  mailCmd
    .command('remove')
    .description('Remove a registered mail account')
    .argument('<name>', 'Mail account name')
    .action(async (name: string) => {
      await withCore((core) => {
        const removed = core.mailAccounts.remove(name);
        if (!removed) {
          throw new Error(`Mail account not found: ${name}`);
        }
        core.audit.log({
          actor: 'admin',
          action: 'mail.remove',
          result: 'ok',
          detail: `removed mail account "${name}"`,
        });
        io.stdout(`Removed mail account "${name}"\n`);
      });
    });
}
