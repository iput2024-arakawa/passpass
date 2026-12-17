#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Command, CommanderError } from 'commander';
import type { ContextFactory } from '../browser/sessionManager.js';
import type { KeychainKeyProvider } from '../core/index.js';
import { registerAliasCommands } from './commands/alias.js';
import { registerAuditCommands } from './commands/audit.js';
import { registerCredentialCommands } from './commands/credential.js';
import { registerDoctorCommand } from './commands/doctor.js';
import { registerInitCommand } from './commands/init.js';
import { registerLoginTestCommand } from './commands/loginTest.js';
import { registerMailCommands } from './commands/mail.js';
import { registerResolveCommand } from './commands/resolve.js';
import { registerRotateKeyCommand } from './commands/rotateKey.js';
import { registerSiteCommands } from './commands/site.js';
import { registerTwoFactorCommands } from './commands/twofactor.js';
import { registerWebCommand, type OpenBrowserFn } from './commands/web.js';
import { formatError } from './helpers.js';
import { defaultIo, type CliIo } from './io.js';

export type { CliIo } from './io.js';
export { defaultIo } from './io.js';

export interface MainOptions {
  contextFactory?: ContextFactory;
  keychainProvider?: KeychainKeyProvider;
  checkChromium?: () => Promise<void>;
  openBrowser?: OpenBrowserFn;
}

function createProgram(io: CliIo, options: MainOptions = {}): Command {
  const program = new Command();
  program
    .name('pass-pass')
    .description('Admin CLI for pass-pass')
    .exitOverride()
    .configureOutput({
      writeOut: (str) => io.stdout(str),
      writeErr: (str) => io.stderr(str),
      outputError: () => {
        // Error messages are formatted and printed centrally in main().
      },
    });

  registerInitCommand(program, io);
  registerSiteCommands(program, io);
  registerAliasCommands(program, io);
  registerCredentialCommands(program, io);
  registerTwoFactorCommands(program, io);
  registerMailCommands(program, io);
  registerAuditCommands(program, io);
  registerResolveCommand(program, io);
  registerLoginTestCommand(program, io, options.contextFactory);
  registerRotateKeyCommand(program, io, options.keychainProvider);
  registerDoctorCommand(program, io, options.checkChromium);
  registerWebCommand(program, io, options.openBrowser);

  return program;
}

export async function main(
  argv: readonly string[],
  io: CliIo = defaultIo,
  options: MainOptions = {},
): Promise<number> {
  const program = createProgram(io, options);
  try {
    await program.parseAsync([...argv]);
    return 0;
  } catch (err) {
    if (err instanceof CommanderError) {
      if (err.exitCode === 0) {
        return 0;
      }
      if (err.code === 'commander.help') {
        return 1;
      }
      io.stderr(`${formatError(err)}\n`);
      if (process.env.PASS_PASS_DEBUG === '1' && err.stack) {
        io.stderr(`${err.stack}\n`);
      }
      return 1;
    }

    io.stderr(`${formatError(err)}\n`);
    if (process.env.PASS_PASS_DEBUG === '1' && err instanceof Error && err.stack) {
      io.stderr(`${err.stack}\n`);
    }
    return 1;
  }
}

function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (!entry) {
    return false;
  }
  try {
    return fs.realpathSync(entry) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return path.resolve(entry) === fileURLToPath(import.meta.url);
  }
}

if (isDirectExecution()) {
  void main(process.argv, defaultIo).then((code) => {
    process.exitCode = code;
  });
}
