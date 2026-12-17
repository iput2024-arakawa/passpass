import type { Command } from 'commander';
import { formatTable, parsePositiveInt, withCore, writeJson } from '../helpers.js';
import type { CliIo } from '../io.js';

interface AuditListOptions {
  limit?: string;
  json?: boolean;
}

export function registerAuditCommands(program: Command, io: CliIo): void {
  const auditCmd = program.command('audit').description('View audit logs');

  auditCmd
    .command('list')
    .description('List audit log entries (newest first)')
    .option('--limit <n>', 'Maximum number of entries to show', '50')
    .option('--json', 'Output as JSON')
    .action(async (opts: AuditListOptions) => {
      const limit = parsePositiveInt(opts.limit ?? '50', 'limit');
      await withCore((core) => {
        const entries = core.audit.list(limit);
        if (opts.json) {
          writeJson(io, entries);
          return;
        }
        if (entries.length === 0) {
          io.stdout('(no audit logs)\n');
          return;
        }
        const table = formatTable(
          ['ID', 'AT', 'ACTOR', 'ACTION', 'SITE', 'RESULT', 'DETAIL'],
          entries.map((entry) => [
            String(entry.id),
            entry.at,
            entry.actor,
            entry.action,
            entry.siteId === null ? '-' : String(entry.siteId),
            entry.result,
            entry.detail ?? '-',
          ]),
        );
        io.stdout(table);
      });
    });
}
