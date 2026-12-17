import type { Command } from 'commander';
import type { AliasConflict } from '../../core/index.js';
import { formatTable, parsePositiveInt, withCore } from '../helpers.js';
import type { CliIo } from '../io.js';

interface AliasAddOptions {
  force?: boolean;
}

function formatConflictList(conflicts: readonly AliasConflict[]): string {
  return conflicts
    .map((c) => {
      const kind = c.matchedBy === 'name' ? '正式名称' : `別名 "${c.matchedValue}"`;
      return `サイト "${c.siteName}" (ID: ${c.siteId}) の${kind}`;
    })
    .join(', ');
}

export function registerAliasCommands(program: Command, io: CliIo): void {
  const aliasCmd = program.command('alias').description('Manage site aliases');

  aliasCmd
    .command('add')
    .description('Add an alias to a site')
    .argument('<siteId>', 'Site ID')
    .argument('<alias>', 'Alias name')
    .option('--force', 'Add alias even if it conflicts with another site')
    .action(async (rawSiteId: string, alias: string, opts: AliasAddOptions) => {
      const siteId = parsePositiveInt(rawSiteId, 'siteId');
      await withCore((core) => {
        const site = core.sites.get(siteId);
        if (!site) {
          throw new Error(`Site not found: ${siteId}`);
        }

        const conflicts = core.aliases.findConflicts(alias, siteId);
        if (conflicts.length > 0) {
          const conflictSummary = formatConflictList(conflicts);
          if (!opts.force) {
            throw new Error(
              `Alias "${alias}" conflicts with ${conflictSummary}. Use --force to add anyway.`,
            );
          }
          io.stderr(`Warning: Alias "${alias}" conflicts with ${conflictSummary}.\n`);
        }

        const added = core.aliases.add(siteId, alias);
        core.audit.log({
          actor: 'admin',
          action: 'alias.add',
          siteId,
          result: 'ok',
          detail: opts.force && conflicts.length > 0 ? `added alias "${added.alias}" (forced)` : `added alias "${added.alias}"`,
        });
        io.stdout(`Added alias ${added.id} ("${added.alias}") to site ${siteId}\n`);
      });
    });

  aliasCmd
    .command('remove')
    .description('Remove an alias from a site')
    .argument('<siteId>', 'Site ID')
    .argument('<alias>', 'Alias name')
    .action(async (rawSiteId: string, alias: string) => {
      const siteId = parsePositiveInt(rawSiteId, 'siteId');
      await withCore((core) => {
        const site = core.sites.get(siteId);
        if (!site) {
          throw new Error(`Site not found: ${siteId}`);
        }
        const removed = core.aliases.remove(siteId, alias);
        if (!removed) {
          throw new Error(`Alias not found for site ${siteId}: ${alias}`);
        }
        core.audit.log({
          actor: 'admin',
          action: 'alias.remove',
          siteId,
          result: 'ok',
          detail: `removed alias "${alias}"`,
        });
        io.stdout(`Removed alias "${alias}" from site ${siteId}\n`);
      });
    });

  aliasCmd
    .command('list')
    .description('List aliases for a site')
    .argument('<siteId>', 'Site ID')
    .action(async (rawSiteId: string) => {
      const siteId = parsePositiveInt(rawSiteId, 'siteId');
      await withCore((core) => {
        const site = core.sites.get(siteId);
        if (!site) {
          throw new Error(`Site not found: ${siteId}`);
        }
        const aliases = core.aliases.listBySite(siteId);
        if (aliases.length === 0) {
          io.stdout('(no aliases)\n');
          return;
        }
        const table = formatTable(
          ['ID', 'ALIAS', 'NORMALIZED'],
          aliases.map((a) => [String(a.id), a.alias, a.aliasNormalized]),
        );
        io.stdout(table);
      });
    });
}
