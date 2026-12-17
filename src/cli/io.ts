import { createInterface } from 'node:readline/promises';

export interface CliIo {
  stdout(text: string): void;
  stderr(text: string): void;
  readSecret(prompt: string): Promise<string>;
  readLine(prompt: string): Promise<string>;
  readStdin(): Promise<string>;
}

async function defaultReadSecret(prompt: string): Promise<string> {
  const stdin = process.stdin;
  if (!stdin.isTTY || typeof stdin.setRawMode !== 'function') {
    throw new Error('Secret input requires a TTY. Use --password-stdin for non-interactive input.');
  }

  process.stderr.write(prompt);

  const wasRaw = stdin.isRaw;
  stdin.setRawMode(true);
  stdin.resume();
  stdin.setEncoding('utf8');

  return new Promise<string>((resolve, reject) => {
    const chars: string[] = [];

    const cleanup = (): void => {
      stdin.off('data', onData);
      stdin.setRawMode(Boolean(wasRaw));
      stdin.pause();
    };

    const onData = (chunk: string): void => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') {
          cleanup();
          process.stderr.write('\n');
          resolve(chars.join(''));
          return;
        }
        if (ch === '\u0003') {
          cleanup();
          process.stderr.write('\n');
          reject(new Error('Input aborted'));
          return;
        }
        if (ch === '\u0004') {
          cleanup();
          process.stderr.write('\n');
          resolve(chars.join(''));
          return;
        }
        if (ch === '\u007f' || ch === '\b') {
          chars.pop();
          continue;
        }
        if (ch >= ' ') {
          chars.push(ch);
        }
      }
    };

    stdin.on('data', onData);
  });
}

async function defaultReadLine(prompt: string): Promise<string> {
  if (!process.stdin.isTTY) {
    throw new Error('Interactive input requires a TTY.');
  }
  const rl = createInterface({
    input: process.stdin,
    output: process.stderr,
  });
  try {
    return await rl.question(prompt);
  } finally {
    rl.close();
  }
}

async function defaultReadStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : (chunk as Buffer));
  }
  return Buffer.concat(chunks).toString('utf8');
}

export const defaultIo: CliIo = {
  stdout(text: string): void {
    process.stdout.write(text);
  },
  stderr(text: string): void {
    process.stderr.write(text);
  },
  readSecret: defaultReadSecret,
  readLine: defaultReadLine,
  readStdin: defaultReadStdin,
};
