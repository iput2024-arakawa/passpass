import type { Command } from 'commander';
import { assertSafePlaywrightEnv } from '../../browser/debugGuard.js';
import { SessionManager, type ContextFactory } from '../../browser/sessionManager.js';
import { parsePositiveInt, withCore } from '../helpers.js';
import type { CliIo } from '../io.js';

interface LoginTestOptions {
  label?: string;
  headful?: boolean;
}

export function registerLoginTestCommand(
  program: Command,
  io: CliIo,
  contextFactory?: ContextFactory,
): void {
  program
    .command('login-test')
    .description('Test logging in to a registered site')
    .argument('<siteId>', 'Site ID')
    .option('--label <label>', 'Credential label to use')
    .option('--headful', 'Open a visible browser window for manual authentication')
    .action(async (rawSiteId: string, opts: LoginTestOptions) => {
      assertSafePlaywrightEnv();
      const siteId = parsePositiveInt(rawSiteId, 'siteId');
      await withCore(async (core) => {
        const sessionManager = new SessionManager(core, {
          contextFactory,
          headful: Boolean(opts.headful),
          onHumanWait: () => {
            io.stdout('ブラウザで認証を完了してください（最大 5 分）\n');
          },
          auditActor: 'admin',
          loginAction: 'login_test',
        });

        try {
          let result = await sessionManager.login({
            siteId,
            ...(opts.label !== undefined ? { account: opts.label } : {}),
          });

          io.stdout(`Status: ${result.status}\n`);

          if (result.status === '2fa_required') {
            io.stdout(`Method: ${result.method}\n`);
            if (result.hint) {
              if (result.hint.mailSender) {
                io.stdout(`Mail sender: ${result.hint.mailSender}\n`);
              }
              if (result.hint.mailSubject) {
                io.stdout(`Mail subject: ${result.hint.mailSubject}\n`);
              }
            }
            const code = (await io.readLine('2FA code: ')).trim();
            result = await sessionManager.submit2faCode(result.sessionId, code);
            io.stdout(`Status: ${result.status}\n`);
          }

          if (result.status === 'logged_in') {
            io.stdout(`Logged in to site ${result.siteId} (account: ${result.account})\n`);
            return;
          }

          if (result.status === 'account_required') {
            io.stdout(`Multiple accounts available: ${result.accounts.join(', ')}\n`);
            return;
          }

          if (result.status === 'human_required') {
            io.stdout(`${result.message}\n`);
            return;
          }

          if (result.status === 'denied' || result.status === 'failed') {
            throw new Error(result.message);
          }
        } finally {
          await sessionManager.closeAll();
        }
      });
    });
}
