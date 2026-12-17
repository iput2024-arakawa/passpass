import type { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { normalize } from '../normalize.js';

const DOMAIN_LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export const allowedDomainSchema = z
  .string()
  .min(1)
  .max(253)
  .transform((value) => value.toLowerCase())
  .refine(
    (value) => {
      const labels = value.split('.');
      return labels.length >= 2 && labels.every((label) => DOMAIN_LABEL_PATTERN.test(label));
    },
    {
      message: 'Invalid domain name',
    },
  );

export const allowedDomainsSchema = z.array(allowedDomainSchema).min(1);

export const loginConfigSchema = z.object({
  usernameSelector: z.string().min(1),
  passwordSelector: z.string().min(1),
  submitSelector: z.string().min(1),
  successSelector: z.string().min(1).optional(),
  successUrlPattern: z
    .string()
    .min(1)
    .refine(
      (pattern) => {
        try {
          new RegExp(pattern);
          return true;
        } catch {
          return false;
        }
      },
      { message: 'successUrlPattern must be a valid regular expression' },
    )
    .optional(),
  twoFactorSelector: z.string().min(1).optional(),
});

export type LoginConfig = z.infer<typeof loginConfigSchema>;

export const usagePolicySchema = z.enum(['normal', 'read_only', 'confirm', 'disabled']);
export type UsagePolicy = z.infer<typeof usagePolicySchema>;

export interface Site {
  id: number;
  name: string;
  nameNormalized: string;
  loginUrl: string;
  allowedDomains: string[];
  loginConfig: LoginConfig;
  usagePolicy: UsagePolicy;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface CreateSiteInput {
  name: string;
  loginUrl: string;
  allowedDomains: string[];
  loginConfig: LoginConfig;
  usagePolicy?: UsagePolicy;
  enabled?: boolean;
}

export interface UpdateSiteInput {
  name?: string;
  loginUrl?: string;
  allowedDomains?: string[];
  loginConfig?: LoginConfig;
  usagePolicy?: UsagePolicy;
  enabled?: boolean;
}

export interface ListSitesOptions {
  includeDisabled?: boolean;
}

export interface SitesRepo {
  create(input: CreateSiteInput): Site;
  get(id: number): Site | null;
  list(options?: ListSitesOptions): Site[];
  update(id: number, input: UpdateSiteInput): Site;
  setEnabled(id: number, enabled: boolean): Site;
}

interface SiteRow {
  id: number;
  name: string;
  name_normalized: string;
  login_url: string;
  allowed_domains: string;
  login_config: string;
  usage_policy: string;
  enabled: number;
  created_at: string;
  updated_at: string;
}

export function isHostAllowed(host: string, allowedDomains: readonly string[]): boolean {
  const normalizedHost = host.toLowerCase();
  return allowedDomains.some((domain) => {
    const normalizedDomain = domain.toLowerCase();
    return normalizedHost === normalizedDomain || normalizedHost.endsWith(`.${normalizedDomain}`);
  });
}

function validateLoginUrl(loginUrl: string, allowedDomains: readonly string[]): string {
  let parsed: URL;
  try {
    parsed = new URL(loginUrl);
  } catch {
    throw new Error('login_url must be a valid URL');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('login_url must use https protocol');
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error('login_url must not contain embedded credentials');
  }
  if (!parsed.hostname || !isHostAllowed(parsed.hostname, allowedDomains)) {
    throw new Error('login_url host must match allowed_domains');
  }
  return loginUrl;
}

function validateSiteName(name: string): { name: string; nameNormalized: string } {
  if (name.trim().length === 0) {
    throw new Error('Site name must not be empty');
  }
  const nameNormalized = normalize(name);
  if (nameNormalized.length === 0) {
    throw new Error('Normalized site name must not be empty');
  }
  return { name, nameNormalized };
}

function mapSiteRow(row: SiteRow): Site {
  const allowedDomains = allowedDomainsSchema.parse(JSON.parse(row.allowed_domains));
  const loginConfig = loginConfigSchema.parse(JSON.parse(row.login_config));
  const usagePolicy = usagePolicySchema.parse(row.usage_policy);

  return {
    id: row.id,
    name: row.name,
    nameNormalized: row.name_normalized,
    loginUrl: row.login_url,
    allowedDomains,
    loginConfig,
    usagePolicy,
    enabled: row.enabled === 1,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function createSitesRepo(db: DatabaseSync): SitesRepo {
  const insertStmt = db.prepare(`
    INSERT INTO sites (
      name,
      name_normalized,
      login_url,
      allowed_domains,
      login_config,
      usage_policy,
      enabled,
      created_at,
      updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const getByIdStmt = db.prepare(`
    SELECT
      id,
      name,
      name_normalized,
      login_url,
      allowed_domains,
      login_config,
      usage_policy,
      enabled,
      created_at,
      updated_at
    FROM sites
    WHERE id = ?
  `);

  const listEnabledStmt = db.prepare(`
    SELECT
      id,
      name,
      name_normalized,
      login_url,
      allowed_domains,
      login_config,
      usage_policy,
      enabled,
      created_at,
      updated_at
    FROM sites
    WHERE enabled = 1
    ORDER BY id ASC
  `);

  const listAllStmt = db.prepare(`
    SELECT
      id,
      name,
      name_normalized,
      login_url,
      allowed_domains,
      login_config,
      usage_policy,
      enabled,
      created_at,
      updated_at
    FROM sites
    ORDER BY id ASC
  `);

  const updateStmt = db.prepare(`
    UPDATE sites
    SET
      name = ?,
      name_normalized = ?,
      login_url = ?,
      allowed_domains = ?,
      login_config = ?,
      usage_policy = ?,
      enabled = ?,
      updated_at = ?
    WHERE id = ?
  `);

  const setEnabledStmt = db.prepare(`
    UPDATE sites
    SET enabled = ?, updated_at = ?
    WHERE id = ?
  `);

  function get(id: number): Site | null {
    const row = getByIdStmt.get(id) as SiteRow | undefined;
    return row ? mapSiteRow(row) : null;
  }

  return {
    create(input: CreateSiteInput): Site {
      const { name, nameNormalized } = validateSiteName(input.name);
      const allowedDomains = allowedDomainsSchema.parse(input.allowedDomains);
      const loginConfig = loginConfigSchema.parse(input.loginConfig);
      const usagePolicy = usagePolicySchema.parse(input.usagePolicy ?? 'normal');
      const loginUrl = validateLoginUrl(input.loginUrl, allowedDomains);
      const enabled = input.enabled ?? true;
      const now = new Date().toISOString();

      const result = insertStmt.run(
        name,
        nameNormalized,
        loginUrl,
        JSON.stringify(allowedDomains),
        JSON.stringify(loginConfig),
        usagePolicy,
        enabled ? 1 : 0,
        now,
        now,
      );

      const created = get(Number(result.lastInsertRowid));
      if (!created) {
        throw new Error('Failed to load newly created site');
      }
      return created;
    },

    get,

    list(options: ListSitesOptions = {}): Site[] {
      const stmt = options.includeDisabled ? listAllStmt : listEnabledStmt;
      const rows = stmt.all() as unknown as SiteRow[];
      return rows.map(mapSiteRow);
    },

    update(id: number, input: UpdateSiteInput): Site {
      const existing = get(id);
      if (!existing) {
        throw new Error(`Site not found: ${id}`);
      }

      const { name, nameNormalized } =
        input.name !== undefined
          ? validateSiteName(input.name)
          : { name: existing.name, nameNormalized: existing.nameNormalized };

      const allowedDomains =
        input.allowedDomains !== undefined
          ? allowedDomainsSchema.parse(input.allowedDomains)
          : existing.allowedDomains;

      const loginUrl = validateLoginUrl(input.loginUrl ?? existing.loginUrl, allowedDomains);

      const loginConfig =
        input.loginConfig !== undefined
          ? loginConfigSchema.parse(input.loginConfig)
          : existing.loginConfig;

      const usagePolicy =
        input.usagePolicy !== undefined
          ? usagePolicySchema.parse(input.usagePolicy)
          : existing.usagePolicy;

      const enabled = input.enabled ?? existing.enabled;
      const now = new Date().toISOString();

      updateStmt.run(
        name,
        nameNormalized,
        loginUrl,
        JSON.stringify(allowedDomains),
        JSON.stringify(loginConfig),
        usagePolicy,
        enabled ? 1 : 0,
        now,
        id,
      );

      const updated = get(id);
      if (!updated) {
        throw new Error(`Site not found after update: ${id}`);
      }
      return updated;
    },

    setEnabled(id: number, enabled: boolean): Site {
      const now = new Date().toISOString();
      const result = setEnabledStmt.run(enabled ? 1 : 0, now, id);
      if (result.changes === 0) {
        throw new Error(`Site not found: ${id}`);
      }
      const updated = get(id);
      if (!updated) {
        throw new Error(`Site not found: ${id}`);
      }
      return updated;
    },
  };
}
