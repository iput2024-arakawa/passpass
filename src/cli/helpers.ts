import { CommanderError } from 'commander';
import { ZodError } from 'zod';
import { openCore, type Core } from '../core/index.js';
import type { CliIo } from './io.js';

export async function withCore<T>(fn: (core: Core) => Promise<T> | T): Promise<T> {
  const core = await openCore();
  try {
    return await fn(core);
  } finally {
    core.close();
  }
}

export function parsePositiveInt(raw: string, label: string): number {
  if (!/^\d+$/.test(raw)) {
    throw new Error(`Invalid ${label}: ${raw}`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`Invalid ${label}: ${raw}`);
  }
  return value;
}

export function collectRepeatable(value: string, previous?: string[]): string[] {
  return [...(previous ?? []), value];
}

function charDisplayWidth(char: string): number {
  const code = char.codePointAt(0);
  if (code === undefined) {
    return 0;
  }
  if (
    (code >= 0x1100 && code <= 0x115f) ||
    (code >= 0x2e80 && code <= 0xa4cf) ||
    (code >= 0xac00 && code <= 0xd7a3) ||
    (code >= 0xf900 && code <= 0xfaff) ||
    (code >= 0xfe10 && code <= 0xfe19) ||
    (code >= 0xfe30 && code <= 0xfe6f) ||
    (code >= 0xff01 && code <= 0xff60) ||
    (code >= 0xffe0 && code <= 0xffe6)
  ) {
    return 2;
  }
  return 1;
}

function displayWidth(text: string): number {
  let width = 0;
  for (const ch of text) {
    width += charDisplayWidth(ch);
  }
  return width;
}

function padDisplayEnd(text: string, targetWidth: number): string {
  const diff = targetWidth - displayWidth(text);
  return diff > 0 ? text + ' '.repeat(diff) : text;
}

export function formatTable(
  headers: readonly string[],
  rows: ReadonlyArray<readonly string[]>,
): string {
  const widths = headers.map((header) => displayWidth(header));
  for (const row of rows) {
    for (let i = 0; i < headers.length; i += 1) {
      const cell = row[i] ?? '';
      const w = displayWidth(cell);
      if (w > (widths[i] ?? 0)) {
        widths[i] = w;
      }
    }
  }

  const formatRow = (cells: readonly string[]): string =>
    cells
      .map((cell, i) => (i === cells.length - 1 ? cell : padDisplayEnd(cell, widths[i] ?? 0)))
      .join('  ');

  const lines: string[] = [
    formatRow(headers),
    widths.map((w) => '-'.repeat(w)).join('  '),
    ...rows.map((row) => formatRow(row)),
  ];

  return `${lines.join('\n')}\n`;
}

export function writeJson(io: CliIo, value: unknown): void {
  io.stdout(`${JSON.stringify(value, null, 2)}\n`);
}

export function formatError(err: unknown): string {
  if (err instanceof ZodError) {
    const parts = err.issues.map((issue) => {
      const pathStr = issue.path.length > 0 ? issue.path.join('.') : 'input';
      return `${pathStr}: ${issue.message}`;
    });
    return parts.join('; ').replace(/\s+/g, ' ').trim();
  }

  if (err instanceof CommanderError) {
    return err.message.replace(/^error:\s*/i, '').replace(/\s+/g, ' ').trim();
  }

  if (err instanceof Error) {
    return err.message.replace(/\s+/g, ' ').trim();
  }

  return String(err).replace(/\s+/g, ' ').trim();
}
