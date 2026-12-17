import type { DatabaseSync } from 'node:sqlite';
import { openDb } from './db.js';
import {
  KeychainKeyProvider,
  createKeyProvider,
  type KeyProvider,
} from './keyProvider.js';
import { createAliasesRepo, type AliasesRepo } from './repo/aliases.js';
import { createAuditRepo, type AuditRepo } from './repo/audit.js';
import { createAuthFlowsRepo, type AuthFlowsRepo } from './repo/authFlows.js';
import { createCredentialsRepo, type CredentialsRepo } from './repo/credentials.js';
import { createMailAccountsRepo, type MailAccountsRepo } from './repo/mailAccounts.js';
import { createSessionStatesRepo, type SessionStatesRepo } from './repo/sessionStates.js';
import { createSitesRepo, type SitesRepo } from './repo/sites.js';
import { resolveSite, type ResolveResult } from './resolve.js';

export { ensureDataDir, getDataDir, getDbPath } from './paths.js';
export {
  EnvKeyProvider,
  KEYCHAIN_ACCOUNT,
  KEYCHAIN_PENDING_ACCOUNT,
  KEYCHAIN_SERVICE,
  KeychainKeyProvider,
  MASTER_KEY_BYTES,
  MASTER_KEY_ENV_VAR,
  createKeyProvider,
  type ExecFileFn,
  type InitKeyResult,
  type KeyProvider,
} from './keyProvider.js';
export { decrypt, encrypt, type CryptoPurpose } from './crypto.js';
export { CURRENT_SCHEMA_VERSION, openDb } from './db.js';
export { reencryptDatabase, rotateMasterKey, type ReencryptCounts } from './rotateKey.js';
export { normalize } from './normalize.js';
export {
  resolveSite,
  type Candidate,
  type ResolveResult,
  type ResolveStatus,
} from './resolve.js';
export {
  allowedDomainSchema,
  allowedDomainsSchema,
  createSitesRepo,
  isHostAllowed,
  loginConfigSchema,
  usagePolicySchema,
  type CreateSiteInput,
  type ListSitesOptions,
  type LoginConfig,
  type Site,
  type SitesRepo,
  type UpdateSiteInput,
  type UsagePolicy,
} from './repo/sites.js';
export {
  createAliasesRepo,
  type AliasConflict,
  type AliasesRepo,
  type SiteAlias,
} from './repo/aliases.js';
export {
  createCredentialsRepo,
  type CredentialSummary,
  type CredentialsRepo,
  type DecryptedCredential,
  type ListCredentialsOptions,
  type SetCredentialInput,
} from './repo/credentials.js';
export {
  createAuthFlowsRepo,
  mergeAuthFlowInput,
  twoFactorTypeSchema,
  type AuthFlow,
  type AuthFlowPatch,
  type AuthFlowsRepo,
  type TwoFactorType,
  type UpsertAuthFlowInput,
} from './repo/authFlows.js';
export { createSessionStatesRepo, type SessionStatesRepo } from './repo/sessionStates.js';
export {
  createMailAccountsRepo,
  type DecryptedMailAccount,
  type MailAccountSummary,
  type MailAccountsRepo,
  type MailProvider,
  type UpsertGmailInput,
} from './repo/mailAccounts.js';
export {
  auditActorSchema,
  createAuditRepo,
  type AuditActor,
  type AuditLogEntry,
  type AuditLogInput,
  type AuditQueryOptions,
  type AuditRepo,
} from './repo/audit.js';

export interface OpenCoreOptions {
  dbPath?: string;
  keyProvider?: KeyProvider;
}

export interface Core {
  db: DatabaseSync;
  sites: SitesRepo;
  aliases: AliasesRepo;
  credentials: CredentialsRepo;
  authFlows: AuthFlowsRepo;
  sessionStates: SessionStatesRepo;
  mailAccounts: MailAccountsRepo;
  audit: AuditRepo;
  resolve(query: string): ResolveResult;
  close(): void;
}

export async function openCore(options: OpenCoreOptions = {}): Promise<Core> {
  const keyProvider = options.keyProvider ?? createKeyProvider();
  const db = openDb(options.dbPath);
  let key: Buffer;
  try {
    key =
      keyProvider instanceof KeychainKeyProvider
        ? await keyProvider.getKey(db)
        : await keyProvider.getKey();
  } catch (err) {
    db.close();
    throw err;
  }

  return {
    db,
    sites: createSitesRepo(db),
    aliases: createAliasesRepo(db),
    credentials: createCredentialsRepo(db, key),
    authFlows: createAuthFlowsRepo(db),
    sessionStates: createSessionStatesRepo(db, key),
    mailAccounts: createMailAccountsRepo(db, key),
    audit: createAuditRepo(db),
    resolve(query: string): ResolveResult {
      return resolveSite(db, query);
    },
    close(): void {
      db.close();
    },
  };
}
