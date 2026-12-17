import type { Command } from 'commander';
import type { Candidate } from '../../core/index.js';
import { formatTable, withCore, writeJson } from '../helpers.js';
import type { CliIo } from '../io.js';

interface ResolveOptions {
  json?: boolean;
}

function formatCandidatesTable(candidates: readonly Candidate[]): string {
  return formatTable(
    ['ID', 'NAME', 'ALIASES', 'LOGIN URL'],
    candidates.map((c) => [
      String(c.siteId),
      c.name,
      c.aliases.join(', ') || '-',
      c.loginUrl,
    ]),
  );
}

export function registerResolveCommand(program: Command, io: CliIo): void {
  program
    .command('resolve')
    .description('Resolve a site name or alias query')
    .argument('<query>', 'Site name or alias query')
    .option('--json', 'Output as JSON')
    .action(async (query: string, opts: ResolveOptions) => {
      await withCore((core) => {
        const result = core.resolve(query);
        if (opts.json) {
          writeJson(io, result);
          return;
        }

        io.stdout(`Status: ${result.status}\n`);
        if (result.candidates.length > 0) {
          io.stdout(formatCandidatesTable(result.candidates));
          return;
        }
        if (result.suggestions.length > 0) {
          io.stdout('Suggestions:\n');
          io.stdout(formatCandidatesTable(result.suggestions));
          return;
        }
        io.stdout('(no matches)\n');
      });
    });
}
