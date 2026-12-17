import { execFile as execFileCallback } from 'node:child_process';
import { promisify } from 'node:util';
import type { Command } from 'commander';
import { openCore } from '../../core/index.js';
import { createWebServer } from '../../web/server.js';
import { parsePositiveInt } from '../helpers.js';
import type { CliIo } from '../io.js';

const execFileAsync = promisify(execFileCallback);

interface WebCommandOptions {
  port?: string;
}

export type OpenBrowserFn = (url: string) => Promise<void>;

async function defaultOpenBrowser(url: string): Promise<void> {
  try {
    await execFileAsync('open', [url]);
  } catch {
    // User can open the printed URL manually
  }
}

export function registerWebCommand(
  program: Command,
  io: CliIo,
  openBrowser: OpenBrowserFn = defaultOpenBrowser,
): void {
  program
    .command('web')
    .description('Start the local admin web interface on 127.0.0.1')
    .option('--port <port>', 'Port number to listen on', '4780')
    .action(async (opts: WebCommandOptions) => {
      const port = parsePositiveInt(opts.port ?? '4780', 'port');
      if (port > 65535) {
        throw new Error(`Invalid port: ${port}`);
      }

      const core = await openCore();
      const webServer = await createWebServer({ core, port });

      io.stdout(`管理画面を起動しました（終了するには Ctrl+C を押してください）\n`);
      io.stdout(`${webServer.authUrl}\n`);
      await openBrowser(webServer.authUrl);

      await new Promise<void>((resolve) => {
        const shutdown = (): void => {
          process.off('SIGINT', shutdown);
          process.off('SIGTERM', shutdown);
          resolve();
        };
        process.on('SIGINT', shutdown);
        process.on('SIGTERM', shutdown);
      });

      await webServer.close();
      core.close();
    });
}
