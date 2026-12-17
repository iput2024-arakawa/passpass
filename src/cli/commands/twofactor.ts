import type { Command } from 'commander';
import { mergeAuthFlowInput, twoFactorTypeSchema } from '../../core/index.js';
import { formatTable, parsePositiveInt, withCore, writeJson } from '../helpers.js';
import type { CliIo } from '../io.js';

interface TwoFactorSetOptions {
  type: string;
  codeInputSelector?: string;
  codeSubmitSelector?: string;
  mailAccount?: string;
  mailSender?: string;
  mailSubject?: string;
  codeRegex?: string;
  codeTtl?: string;
  rememberDevice?: string | boolean;
}

interface TwoFactorShowOptions {
  json?: boolean;
}

export function registerTwoFactorCommands(program: Command, io: CliIo): void {
  const tfCmd = program.command('twofactor').description('Manage two-factor authentication flows');

  tfCmd
    .command('set')
    .description('Configure two-factor authentication for a site (merges with existing settings)')
    .argument('<siteId>', 'Site ID')
    .requiredOption(
      '--type <type>',
      '2FA type (none|email_code_ai|email_code_server|totp|sms_code|push|manual)',
    )
    .option('--code-input-selector <selector>', 'CSS selector for 2FA code input')
    .option('--code-submit-selector <selector>', 'CSS selector for 2FA code submit button')
    .option('--mail-account <account>', 'Mail account for email-based 2FA')
    .option('--mail-sender <sender>', 'Expected mail sender address')
    .option('--mail-subject <text>', 'Case-insensitive substring expected in mail subject')
    .option('--code-regex <regex>', 'Regular expression to extract verification code')
    .option('--code-ttl <seconds>', 'Code TTL in seconds')
    .option('--remember-device <selector>', 'Enable remember-device using this checkbox selector')
    .option('--no-remember-device', 'Disable remember-device')
    .action(async (rawSiteId: string, opts: TwoFactorSetOptions, cmd: Command) => {
      const siteId = parsePositiveInt(rawSiteId, 'siteId');
      await withCore((core) => {
        const site = core.sites.get(siteId);
        if (!site) {
          throw new Error(`Site not found: ${siteId}`);
        }

        if (opts.mailAccount !== undefined) {
          const exists = core.mailAccounts.list().some((a) => a.name === opts.mailAccount);
          if (!exists) {
            throw new Error(`Mail account not found: ${opts.mailAccount}`);
          }
        }

        const existing = core.authFlows.get(siteId);
        const twoFactorType = twoFactorTypeSchema.parse(opts.type);
        const codeTtlSeconds =
          opts.codeTtl !== undefined
            ? parsePositiveInt(opts.codeTtl, 'code-ttl')
            : existing.codeTtlSeconds;

        let rememberDevice = existing.rememberDevice;
        let rememberDeviceSelector = existing.rememberDeviceSelector;

        const rememberSource = cmd.getOptionValueSource('rememberDevice');
        if (rememberSource === 'cli') {
          if (typeof opts.rememberDevice === 'string') {
            rememberDevice = true;
            rememberDeviceSelector = opts.rememberDevice;
          } else if (opts.rememberDevice === false) {
            rememberDevice = false;
            rememberDeviceSelector = null;
          }
        }

        const mergedInput = mergeAuthFlowInput(existing, {
          twoFactorType,
          ...(opts.codeInputSelector !== undefined
            ? { codeInputSelector: opts.codeInputSelector }
            : {}),
          ...(opts.codeSubmitSelector !== undefined
            ? { codeSubmitSelector: opts.codeSubmitSelector }
            : {}),
          ...(opts.mailAccount !== undefined ? { mailAccount: opts.mailAccount } : {}),
          ...(opts.mailSender !== undefined ? { mailSender: opts.mailSender } : {}),
          ...(opts.mailSubject !== undefined ? { mailSubjectPattern: opts.mailSubject } : {}),
          ...(opts.codeRegex !== undefined ? { codeRegex: opts.codeRegex } : {}),
          codeTtlSeconds,
          rememberDevice,
          rememberDeviceSelector,
        });

        const saved = core.authFlows.upsert(mergedInput);

        core.audit.log({
          actor: 'admin',
          action: 'twofactor.set',
          siteId,
          result: 'ok',
          detail: `updated two-factor flow (type "${saved.twoFactorType}")`,
        });

        io.stdout(`Updated two-factor config for site ${siteId} (type: ${saved.twoFactorType})\n`);
      });
    });

  tfCmd
    .command('show')
    .description('Show two-factor authentication config for a site')
    .argument('<siteId>', 'Site ID')
    .option('--json', 'Output as JSON')
    .action(async (rawSiteId: string, opts: TwoFactorShowOptions) => {
      const siteId = parsePositiveInt(rawSiteId, 'siteId');
      await withCore((core) => {
        const site = core.sites.get(siteId);
        if (!site) {
          throw new Error(`Site not found: ${siteId}`);
        }
        const flow = core.authFlows.get(siteId);
        if (opts.json) {
          writeJson(io, flow);
          return;
        }
        const table = formatTable(
          ['FIELD', 'VALUE'],
          [
            ['siteId', String(flow.siteId)],
            ['twoFactorType', flow.twoFactorType],
            ['codeInputSelector', flow.codeInputSelector ?? '-'],
            ['codeSubmitSelector', flow.codeSubmitSelector ?? '-'],
            ['mailAccount', flow.mailAccount ?? '-'],
            ['mailSender', flow.mailSender ?? '-'],
            ['mailSubjectPattern', flow.mailSubjectPattern ?? '-'],
            ['codeRegex', flow.codeRegex ?? '-'],
            ['codeTtlSeconds', String(flow.codeTtlSeconds)],
            ['rememberDevice', flow.rememberDevice ? 'yes' : 'no'],
            ['rememberDeviceSelector', flow.rememberDeviceSelector ?? '-'],
          ],
        );
        io.stdout(table);
      });
    });
}
