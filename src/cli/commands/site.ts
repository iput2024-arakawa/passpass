import type { Command } from 'commander';
import {
  usagePolicySchema,
  type LoginConfig,
  type UpdateSiteInput,
} from '../../core/index.js';
import {
  collectRepeatable,
  formatTable,
  parsePositiveInt,
  withCore,
  writeJson,
} from '../helpers.js';
import type { CliIo } from '../io.js';

interface SiteAddOptions {
  name: string;
  loginUrl: string;
  allowedDomain: string[];
  usernameSelector: string;
  passwordSelector: string;
  submitSelector: string;
  successSelector?: string;
  successUrlPattern?: string;
  twoFactorSelector?: string;
  policy?: string;
}

interface SiteListOptions {
  all?: boolean;
  json?: boolean;
}

interface SiteShowOptions {
  json?: boolean;
}

interface SiteUpdateOptions {
  name?: string;
  loginUrl?: string;
  allowedDomain?: string[];
  usernameSelector?: string;
  passwordSelector?: string;
  submitSelector?: string;
  successSelector?: string;
  successUrlPattern?: string;
  twoFactorSelector?: string;
  policy?: string;
}

export function registerSiteCommands(program: Command, io: CliIo): void {
  const siteCmd = program.command('site').description('Manage registered sites');

  siteCmd
    .command('add')
    .description('Register a new site')
    .requiredOption('--name <name>', 'Canonical site name')
    .requiredOption('--login-url <url>', 'HTTPS login URL')
    .requiredOption('--allowed-domain <domain>', 'Allowed domain (repeatable)', collectRepeatable)
    .requiredOption('--username-selector <selector>', 'CSS selector for username input')
    .requiredOption('--password-selector <selector>', 'CSS selector for password input')
    .requiredOption('--submit-selector <selector>', 'CSS selector for submit button')
    .option('--success-selector <selector>', 'CSS selector visible after login succeeds')
    .option('--success-url-pattern <regex>', 'Regex matching URL after login succeeds')
    .option('--two-factor-selector <selector>', 'CSS selector visible on 2FA prompt')
    .option('--policy <policy>', 'Usage policy (normal|read_only|confirm|disabled)')
    .action(async (opts: SiteAddOptions) => {
      await withCore((core) => {
        const loginConfig: LoginConfig = {
          usernameSelector: opts.usernameSelector,
          passwordSelector: opts.passwordSelector,
          submitSelector: opts.submitSelector,
          ...(opts.successSelector !== undefined
            ? { successSelector: opts.successSelector }
            : {}),
          ...(opts.successUrlPattern !== undefined
            ? { successUrlPattern: opts.successUrlPattern }
            : {}),
          ...(opts.twoFactorSelector !== undefined
            ? { twoFactorSelector: opts.twoFactorSelector }
            : {}),
        };

        const usagePolicy =
          opts.policy !== undefined ? usagePolicySchema.parse(opts.policy) : undefined;

        const created = core.sites.create({
          name: opts.name,
          loginUrl: opts.loginUrl,
          allowedDomains: opts.allowedDomain,
          loginConfig,
          ...(usagePolicy !== undefined ? { usagePolicy } : {}),
        });

        core.audit.log({
          actor: 'admin',
          action: 'site.add',
          siteId: created.id,
          result: 'ok',
          detail: `created site "${created.name}"`,
        });

        io.stdout(`Created site ${created.id}: ${created.name}\n`);
      });
    });

  siteCmd
    .command('list')
    .description('List registered sites')
    .option('--all', 'Include disabled sites')
    .option('--json', 'Output as JSON')
    .action(async (opts: SiteListOptions) => {
      await withCore((core) => {
        const sites = core.sites.list({ includeDisabled: Boolean(opts.all) });
        const items = sites.map((site) => {
          const aliases = core.aliases.listBySite(site.id).map((a) => a.alias);
          return {
            id: site.id,
            name: site.name,
            aliases,
            loginUrl: site.loginUrl,
            usagePolicy: site.usagePolicy,
            enabled: site.enabled,
          };
        });

        if (opts.json) {
          writeJson(io, items);
          return;
        }

        if (items.length === 0) {
          io.stdout('(no sites)\n');
          return;
        }

        const table = formatTable(
          ['ID', 'NAME', 'ALIASES', 'LOGIN URL', 'POLICY', 'STATUS'],
          items.map((item) => [
            String(item.id),
            item.name,
            item.aliases.join(', ') || '-',
            item.loginUrl,
            item.usagePolicy,
            item.enabled ? 'enabled' : 'disabled',
          ]),
        );
        io.stdout(table);
      });
    });

  siteCmd
    .command('show')
    .description('Show site details')
    .argument('<siteId>', 'Site ID')
    .option('--json', 'Output as JSON')
    .action(async (rawSiteId: string, opts: SiteShowOptions) => {
      const siteId = parsePositiveInt(rawSiteId, 'siteId');
      await withCore((core) => {
        const site = core.sites.get(siteId);
        if (!site) {
          throw new Error(`Site not found: ${siteId}`);
        }
        const aliases = core.aliases.listBySite(siteId);
        const credentials = core.credentials.listBySite(siteId);
        const authFlow = core.authFlows.get(siteId);

        if (opts.json) {
          writeJson(io, { site, aliases, credentials, authFlow });
          return;
        }

        const lines: string[] = [
          `Site #${site.id}: ${site.name}`,
          `  Status:          ${site.enabled ? 'enabled' : 'disabled'}`,
          `  Policy:          ${site.usagePolicy}`,
          `  Login URL:       ${site.loginUrl}`,
          `  Allowed Domains: ${site.allowedDomains.join(', ')}`,
          `  Aliases:         ${aliases.map((a) => a.alias).join(', ') || '(none)'}`,
          `  Login Config:`,
          `    usernameSelector:  ${site.loginConfig.usernameSelector}`,
          `    passwordSelector:  ${site.loginConfig.passwordSelector}`,
          `    submitSelector:    ${site.loginConfig.submitSelector}`,
          `    successSelector:   ${site.loginConfig.successSelector ?? '-'}`,
          `    successUrlPattern: ${site.loginConfig.successUrlPattern ?? '-'}`,
          `    twoFactorSelector: ${site.loginConfig.twoFactorSelector ?? '-'}`,
          `  Two-Factor:`,
          `    type:              ${authFlow.twoFactorType}`,
          `    codeInputSelector: ${authFlow.codeInputSelector ?? '-'}`,
          `    codeSubmitSelector:${authFlow.codeSubmitSelector ? ` ${authFlow.codeSubmitSelector}` : ' -'}`,
          `    mailAccount:       ${authFlow.mailAccount ?? '-'}`,
          `    mailSender:        ${authFlow.mailSender ?? '-'}`,
          `    mailSubject:       ${authFlow.mailSubjectPattern ?? '-'}`,
          `    codeRegex:         ${authFlow.codeRegex ?? '-'}`,
          `    codeTtlSeconds:    ${authFlow.codeTtlSeconds}`,
          `    rememberDevice:    ${authFlow.rememberDevice ? `yes (${authFlow.rememberDeviceSelector ?? '-'})` : 'no'}`,
          `  Credentials:`,
        ];

        io.stdout(`${lines.join('\n')}\n`);
        if (credentials.length === 0) {
          io.stdout('    (none)\n');
        } else {
          const credTable = formatTable(
            ['ID', 'LABEL', 'USERNAME', 'TOTP', 'STATUS'],
            credentials.map((c) => [
              String(c.id),
              c.label,
              c.username,
              c.hasTotp ? 'yes' : 'no',
              c.enabled ? 'enabled' : 'disabled',
            ]),
          );
          io.stdout(credTable);
        }
      });
    });

  siteCmd
    .command('update')
    .description('Update site properties')
    .argument('<siteId>', 'Site ID')
    .option('--name <name>', 'Canonical site name')
    .option('--login-url <url>', 'HTTPS login URL')
    .option('--allowed-domain <domain>', 'Allowed domain (repeatable)', collectRepeatable)
    .option('--username-selector <selector>', 'CSS selector for username input')
    .option('--password-selector <selector>', 'CSS selector for password input')
    .option('--submit-selector <selector>', 'CSS selector for submit button')
    .option('--success-selector <selector>', 'CSS selector visible after login succeeds')
    .option('--success-url-pattern <regex>', 'Regex matching URL after login succeeds')
    .option('--two-factor-selector <selector>', 'CSS selector visible on 2FA prompt')
    .option('--policy <policy>', 'Usage policy (normal|read_only|confirm|disabled)')
    .action(async (rawSiteId: string, opts: SiteUpdateOptions) => {
      const siteId = parsePositiveInt(rawSiteId, 'siteId');
      await withCore((core) => {
        const existing = core.sites.get(siteId);
        if (!existing) {
          throw new Error(`Site not found: ${siteId}`);
        }

        const hasLoginConfigChange =
          opts.usernameSelector !== undefined ||
          opts.passwordSelector !== undefined ||
          opts.submitSelector !== undefined ||
          opts.successSelector !== undefined ||
          opts.successUrlPattern !== undefined ||
          opts.twoFactorSelector !== undefined;

        const mergedLoginConfig: LoginConfig | undefined = hasLoginConfigChange
          ? {
              ...existing.loginConfig,
              ...(opts.usernameSelector !== undefined
                ? { usernameSelector: opts.usernameSelector }
                : {}),
              ...(opts.passwordSelector !== undefined
                ? { passwordSelector: opts.passwordSelector }
                : {}),
              ...(opts.submitSelector !== undefined
                ? { submitSelector: opts.submitSelector }
                : {}),
              ...(opts.successSelector !== undefined
                ? { successSelector: opts.successSelector }
                : {}),
              ...(opts.successUrlPattern !== undefined
                ? { successUrlPattern: opts.successUrlPattern }
                : {}),
              ...(opts.twoFactorSelector !== undefined
                ? { twoFactorSelector: opts.twoFactorSelector }
                : {}),
            }
          : undefined;

        const usagePolicy =
          opts.policy !== undefined ? usagePolicySchema.parse(opts.policy) : undefined;

        const updateInput: UpdateSiteInput = {
          ...(opts.name !== undefined ? { name: opts.name } : {}),
          ...(opts.loginUrl !== undefined ? { loginUrl: opts.loginUrl } : {}),
          ...(opts.allowedDomain !== undefined ? { allowedDomains: opts.allowedDomain } : {}),
          ...(mergedLoginConfig !== undefined ? { loginConfig: mergedLoginConfig } : {}),
          ...(usagePolicy !== undefined ? { usagePolicy } : {}),
        };

        const updated = core.sites.update(siteId, updateInput);

        core.audit.log({
          actor: 'admin',
          action: 'site.update',
          siteId: updated.id,
          result: 'ok',
          detail: `updated site "${updated.name}"`,
        });

        io.stdout(`Updated site ${updated.id}: ${updated.name}\n`);
      });
    });

  siteCmd
    .command('disable')
    .description('Disable a site')
    .argument('<siteId>', 'Site ID')
    .action(async (rawSiteId: string) => {
      const siteId = parsePositiveInt(rawSiteId, 'siteId');
      await withCore((core) => {
        const updated = core.sites.setEnabled(siteId, false);
        core.audit.log({
          actor: 'admin',
          action: 'site.disable',
          siteId: updated.id,
          result: 'ok',
          detail: `disabled site "${updated.name}"`,
        });
        io.stdout(`Disabled site ${updated.id}: ${updated.name}\n`);
      });
    });

  siteCmd
    .command('enable')
    .description('Enable a site')
    .argument('<siteId>', 'Site ID')
    .action(async (rawSiteId: string) => {
      const siteId = parsePositiveInt(rawSiteId, 'siteId');
      await withCore((core) => {
        const updated = core.sites.setEnabled(siteId, true);
        core.audit.log({
          actor: 'admin',
          action: 'site.enable',
          siteId: updated.id,
          result: 'ok',
          detail: `enabled site "${updated.name}"`,
        });
        io.stdout(`Enabled site ${updated.id}: ${updated.name}\n`);
      });
    });
}
