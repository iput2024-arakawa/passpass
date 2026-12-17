import fs from 'node:fs';
import type { Command } from 'commander';
import { chromium } from 'playwright';
import {
  CURRENT_SCHEMA_VERSION,
  KeychainKeyProvider,
  createCredentialsRepo,
  createKeyProvider,
  createSitesRepo,
  ensureDataDir,
  getDataDir,
  getDbPath,
  openDb,
} from '../../core/index.js';
import type { CliIo } from '../io.js';

interface DoctorOptions {
  fix?: boolean;
}

type CheckStatus = 'OK' | 'WARN' | 'NG';

interface CheckResult {
  status: CheckStatus;
  name: string;
  detail: string;
}

async function defaultCheckChromium(): Promise<void> {
  const browser = await chromium.launch({ headless: true });
  try {
    // Launch and immediately close to verify Playwright Chromium works
  } finally {
    await browser.close();
  }
}

export function registerDoctorCommand(
  program: Command,
  io: CliIo,
  checkChromium: () => Promise<void> = defaultCheckChromium,
): void {
  program
    .command('doctor')
    .description('Check permissions, encryption key, database integrity, and Playwright Chromium')
    .option('--fix', 'Automatically fix directory and DB file permissions')
    .action(async (opts: DoctorOptions) => {
      const results: CheckResult[] = [];
      const fix = Boolean(opts.fix);
      const dataDir = getDataDir();
      const dbPath = getDbPath();

      // 1. Data directory permissions (0700)
      if (!fs.existsSync(dataDir)) {
        if (fix) {
          ensureDataDir();
          results.push({
            status: 'OK',
            name: 'data-dir',
            detail: `created ${dataDir} with mode 0700`,
          });
        } else {
          results.push({
            status: 'NG',
            name: 'data-dir',
            detail: `data directory does not exist: ${dataDir} (run init or doctor --fix)`,
          });
        }
      } else {
        const mode = fs.statSync(dataDir).mode & 0o777;
        if (mode === 0o700) {
          results.push({ status: 'OK', name: 'data-dir', detail: `${dataDir} (0700)` });
        } else if (fix) {
          fs.chmodSync(dataDir, 0o700);
          results.push({
            status: 'OK',
            name: 'data-dir',
            detail: `fixed ${dataDir} permissions from 0${mode.toString(8)} to 0700`,
          });
        } else {
          results.push({
            status: 'WARN',
            name: 'data-dir',
            detail: `${dataDir} has mode 0${mode.toString(8)}, expected 0700 (use --fix)`,
          });
        }
      }

      // 2. DB file (and -wal / -shm if present) permissions (0600)
      const dbExists = fs.existsSync(dbPath);
      if (!dbExists) {
        results.push({
          status: 'NG',
          name: 'db-file',
          detail: `database file does not exist: ${dbPath} (run init)`,
        });
      } else {
        const filesToCheck = [dbPath, `${dbPath}-wal`, `${dbPath}-shm`].filter((p) =>
          fs.existsSync(p),
        );
        const badModeFiles: string[] = [];
        let fixedCount = 0;

        for (const filePath of filesToCheck) {
          const mode = fs.statSync(filePath).mode & 0o777;
          if (mode !== 0o600) {
            if (fix) {
              fs.chmodSync(filePath, 0o600);
              fixedCount += 1;
            } else {
              badModeFiles.push(`${filePath} (0${mode.toString(8)})`);
            }
          }
        }

        if (badModeFiles.length > 0) {
          results.push({
            status: 'WARN',
            name: 'db-file',
            detail: `expected 0600 on ${badModeFiles.join(', ')} (use --fix)`,
          });
        } else if (fixedCount > 0) {
          results.push({
            status: 'OK',
            name: 'db-file',
            detail: `fixed permissions to 0600 on ${fixedCount} file(s)`,
          });
        } else {
          results.push({
            status: 'OK',
            name: 'db-file',
            detail: `${filesToCheck.length} file(s) checked (0600)`,
          });
        }
      }

      // 3. Encryption key retrieval + 4. DB schema version + 5. Sample credential decryption
      let key: Buffer | null = null;
      if (dbExists) {
        let db: ReturnType<typeof openDb> | null = null;
        try {
          db = openDb(dbPath);
          const versionRow = db.prepare('PRAGMA user_version').get() as
            | { user_version: number }
            | undefined;
          const version = versionRow?.user_version ?? 0;
          if (version === CURRENT_SCHEMA_VERSION) {
            results.push({
              status: 'OK',
              name: 'db-schema',
              detail: `schema version v${version}`,
            });
          } else {
            results.push({
              status: 'WARN',
              name: 'db-schema',
              detail: `schema version v${version} (expected v${CURRENT_SCHEMA_VERSION})`,
            });
          }

          try {
            const keyProvider = createKeyProvider();
            key =
              keyProvider instanceof KeychainKeyProvider
                ? await keyProvider.getKey(db)
                : await keyProvider.getKey();
            results.push({
              status: 'OK',
              name: 'master-key',
              detail: 'master key retrieved (32 bytes)',
            });
          } catch {
            results.push({
              status: 'NG',
              name: 'master-key',
              detail: 'failed to retrieve master key',
            });
          }

          if (key !== null) {
            const sites = createSitesRepo(db).list({ includeDisabled: true });
            const credentialsRepo = createCredentialsRepo(db, key);
            let firstCredId: number | null = null;
            for (const site of sites) {
              const creds = credentialsRepo.listBySite(site.id);
              if (creds[0]) {
                firstCredId = creds[0].id;
                break;
              }
            }

            if (firstCredId === null) {
              results.push({
                status: 'OK',
                name: 'decrypt-check',
                detail: 'no credentials registered (skipped)',
              });
            } else {
              try {
                const dec = credentialsRepo.getDecrypted(firstCredId);
                if (dec !== null) {
                  results.push({
                    status: 'OK',
                    name: 'decrypt-check',
                    detail: `verified decryption of credential #${firstCredId}`,
                  });
                } else {
                  results.push({
                    status: 'NG',
                    name: 'decrypt-check',
                    detail: `credential #${firstCredId} could not be loaded`,
                  });
                }
              } catch {
                results.push({
                  status: 'NG',
                  name: 'decrypt-check',
                  detail: `failed to decrypt credential #${firstCredId} (master key mismatch?)`,
                });
              }
            }
          }
        } catch {
          results.push({
            status: 'NG',
            name: 'db-schema',
            detail: 'failed to open database',
          });
        } finally {
          db?.close();
        }
      } else {
        try {
          const keyProvider = createKeyProvider();
          await keyProvider.getKey();
          results.push({
            status: 'OK',
            name: 'master-key',
            detail: 'master key retrieved (32 bytes)',
          });
        } catch {
          results.push({
            status: 'NG',
            name: 'master-key',
            detail: 'failed to retrieve master key',
          });
        }
      }

      // 6. Playwright Chromium launch check
      try {
        await checkChromium();
        results.push({
          status: 'OK',
          name: 'playwright-chromium',
          detail: 'Chromium launched and closed cleanly',
        });
      } catch {
        results.push({
          status: 'NG',
          name: 'playwright-chromium',
          detail: 'failed to launch Chromium (run npx playwright install chromium)',
        });
      }

      for (const item of results) {
        const tag = `[${item.status}]`.padEnd(6, ' ');
        io.stdout(`${tag} ${item.name}: ${item.detail}\n`);
      }

      const ngCount = results.filter((r) => r.status === 'NG').length;
      if (ngCount > 0) {
        throw new Error(`Doctor detected ${ngCount} error(s)`);
      }
    });
}
