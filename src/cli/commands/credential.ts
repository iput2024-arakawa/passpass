import type { Command } from 'commander';
import { validateTotpSecret } from '../../twofactor/totp.js';
import { formatTable, parsePositiveInt, withCore, writeJson } from '../helpers.js';
import type { CliIo } from '../io.js';

interface CredentialSetOptions {
  label?: string;
  username: string;
  totp?: boolean;
  passwordStdin?: boolean;
}

interface CredentialListOptions {
  json?: boolean;
}

export function registerCredentialCommands(program: Command, io: CliIo): void {
  const credCmd = program.command('credential').description('Manage site credentials');

  credCmd
    .command('set')
    .description('Register or update credentials for a site')
    .argument('<siteId>', 'Site ID')
    .option('--label <label>', 'Credential label (default: "default")')
    .requiredOption('--username <username>', 'Login username / ID')
    .option('--totp', 'Also input a TOTP secret')
    .option('--password-stdin', 'Read password (and TOTP secret on line 2 with --totp) from stdin')
    .action(async (rawSiteId: string, opts: CredentialSetOptions) => {
      const siteId = parsePositiveInt(rawSiteId, 'siteId');
      await withCore(async (core) => {
        const site = core.sites.get(siteId);
        if (!site) {
          throw new Error(`Site not found: ${siteId}`);
        }

        let password: string;
        let totpSecret: string | undefined;

        if (opts.passwordStdin) {
          const rawInput = await io.readStdin();
          const lines = rawInput.replace(/\r\n/g, '\n').split('\n');
          const firstLine = lines[0] ?? '';
          if (firstLine.length === 0) {
            throw new Error('Password from stdin must not be empty');
          }
          password = firstLine;

          if (opts.totp) {
            const secondLine = lines[1] ?? '';
            if (secondLine.length === 0) {
              throw new Error('TOTP secret (line 2 of stdin) must not be empty');
            }
            totpSecret = secondLine;
          }
        } else {
          const first = await io.readSecret('Password: ');
          const second = await io.readSecret('Confirm password: ');
          if (first !== second) {
            throw new Error('Passwords do not match');
          }
          if (first.length === 0) {
            throw new Error('Password must not be empty');
          }
          password = first;

          if (opts.totp) {
            const secret = await io.readSecret('TOTP secret: ');
            if (secret.length === 0) {
              throw new Error('TOTP secret must not be empty');
            }
            totpSecret = secret;
          }
        }

        if (opts.totp && totpSecret !== undefined) {
          validateTotpSecret(totpSecret);
        }

        const saved = core.credentials.set({
          siteId,
          ...(opts.label !== undefined ? { label: opts.label } : {}),
          username: opts.username,
          password,
          ...(opts.totp ? { totpSecret } : {}),
        });

        core.audit.log({
          actor: 'admin',
          action: 'credential.set',
          siteId,
          result: 'ok',
          detail: `saved credential ${saved.id} (label "${saved.label}", totp=${saved.hasTotp ? 'yes' : 'no'})`,
        });

        io.stdout(
          `Saved credential ${saved.id} for site ${siteId} (label: ${saved.label}, username: ${saved.username})\n`,
        );
      });
    });

  credCmd
    .command('list')
    .description('List credentials for a site (without passwords)')
    .argument('<siteId>', 'Site ID')
    .option('--json', 'Output as JSON')
    .action(async (rawSiteId: string, opts: CredentialListOptions) => {
      const siteId = parsePositiveInt(rawSiteId, 'siteId');
      await withCore((core) => {
        const site = core.sites.get(siteId);
        if (!site) {
          throw new Error(`Site not found: ${siteId}`);
        }
        const credentials = core.credentials.listBySite(siteId);
        if (opts.json) {
          writeJson(io, credentials);
          return;
        }
        if (credentials.length === 0) {
          io.stdout('(no credentials)\n');
          return;
        }
        const table = formatTable(
          ['ID', 'LABEL', 'USERNAME', 'TOTP', 'STATUS'],
          credentials.map((c) => [
            String(c.id),
            c.label,
            c.username,
            c.hasTotp ? 'yes' : 'no',
            c.enabled ? 'enabled' : 'disabled',
          ]),
        );
        io.stdout(table);
      });
    });

  credCmd
    .command('disable')
    .description('Disable a credential')
    .argument('<credentialId>', 'Credential ID')
    .action(async (rawCredentialId: string) => {
      const credentialId = parsePositiveInt(rawCredentialId, 'credentialId');
      await withCore((core) => {
        const updated = core.credentials.setEnabled(credentialId, false);
        core.audit.log({
          actor: 'admin',
          action: 'credential.disable',
          siteId: updated.siteId,
          result: 'ok',
          detail: `disabled credential ${updated.id} (label "${updated.label}")`,
        });
        io.stdout(`Disabled credential ${updated.id} (label: ${updated.label})\n`);
      });
    });

  credCmd
    .command('enable')
    .description('Enable a credential')
    .argument('<credentialId>', 'Credential ID')
    .action(async (rawCredentialId: string) => {
      const credentialId = parsePositiveInt(rawCredentialId, 'credentialId');
      await withCore((core) => {
        const updated = core.credentials.setEnabled(credentialId, true);
        core.audit.log({
          actor: 'admin',
          action: 'credential.enable',
          siteId: updated.siteId,
          result: 'ok',
          detail: `enabled credential ${updated.id} (label "${updated.label}")`,
        });
        io.stdout(`Enabled credential ${updated.id} (label: ${updated.label})\n`);
      });
    });
}
