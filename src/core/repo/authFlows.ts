import type { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';

export const twoFactorTypeSchema = z.enum([
  'none',
  'email_code_ai',
  'email_code_server',
  'totp',
  'sms_code',
  'push',
  'manual',
]);
export type TwoFactorType = z.infer<typeof twoFactorTypeSchema>;

const CODE_REQUIRED_TYPES: ReadonlySet<TwoFactorType> = new Set<TwoFactorType>([
  'email_code_ai',
  'email_code_server',
  'totp',
  'sms_code',
]);

const upsertAuthFlowSchema = z
  .object({
    siteId: z.number().int().positive(),
    twoFactorType: twoFactorTypeSchema.default('none'),
    codeInputSelector: z.string().min(1).nullable().optional(),
    codeSubmitSelector: z.string().min(1).nullable().optional(),
    mailAccount: z.string().min(1).nullable().optional(),
    mailSender: z.string().min(1).nullable().optional(),
    mailSubjectPattern: z.string().min(1).nullable().optional(),
    codeRegex: z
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
        { message: 'codeRegex must be a valid regular expression' },
      )
      .nullable()
      .optional(),
    codeTtlSeconds: z.number().int().positive().default(300),
    rememberDevice: z.boolean().default(false),
    rememberDeviceSelector: z.string().min(1).nullable().optional(),
  })
  .superRefine((data, ctx) => {
    if (CODE_REQUIRED_TYPES.has(data.twoFactorType)) {
      if (!data.codeInputSelector) {
        ctx.addIssue({
          code: 'custom',
          path: ['codeInputSelector'],
          message: `codeInputSelector is required when twoFactorType is ${data.twoFactorType}`,
        });
      }
      if (!data.codeSubmitSelector) {
        ctx.addIssue({
          code: 'custom',
          path: ['codeSubmitSelector'],
          message: `codeSubmitSelector is required when twoFactorType is ${data.twoFactorType}`,
        });
      }
    }

    if (data.twoFactorType === 'email_code_server') {
      if (!data.mailAccount) {
        ctx.addIssue({
          code: 'custom',
          path: ['mailAccount'],
          message: 'mailAccount is required when twoFactorType is email_code_server',
        });
      }
      if (!data.mailSender) {
        ctx.addIssue({
          code: 'custom',
          path: ['mailSender'],
          message: 'mailSender is required when twoFactorType is email_code_server',
        });
      }
      if (!data.codeRegex) {
        ctx.addIssue({
          code: 'custom',
          path: ['codeRegex'],
          message: 'codeRegex is required when twoFactorType is email_code_server',
        });
      }
    }

    if (data.rememberDevice && !data.rememberDeviceSelector) {
      ctx.addIssue({
        code: 'custom',
        path: ['rememberDeviceSelector'],
        message: 'rememberDeviceSelector is required when rememberDevice is true',
      });
    }
  });

export interface AuthFlow {
  siteId: number;
  twoFactorType: TwoFactorType;
  codeInputSelector: string | null;
  codeSubmitSelector: string | null;
  mailAccount: string | null;
  mailSender: string | null;
  /** 件名に含まれる文字列（大文字小文字を区別しない、正規表現ではない） */
  mailSubjectPattern: string | null;
  codeRegex: string | null;
  codeTtlSeconds: number;
  rememberDevice: boolean;
  rememberDeviceSelector: string | null;
}

export interface UpsertAuthFlowInput {
  siteId: number;
  twoFactorType?: TwoFactorType;
  codeInputSelector?: string | null;
  codeSubmitSelector?: string | null;
  mailAccount?: string | null;
  mailSender?: string | null;
  /** 件名に含まれる文字列（大文字小文字を区別しない、正規表現ではない） */
  mailSubjectPattern?: string | null;
  codeRegex?: string | null;
  codeTtlSeconds?: number;
  rememberDevice?: boolean;
  rememberDeviceSelector?: string | null;
}

export interface AuthFlowPatch {
  twoFactorType?: TwoFactorType;
  codeInputSelector?: string | null;
  codeSubmitSelector?: string | null;
  mailAccount?: string | null;
  mailSender?: string | null;
  mailSubjectPattern?: string | null;
  codeRegex?: string | null;
  codeTtlSeconds?: number;
  rememberDevice?: boolean;
  rememberDeviceSelector?: string | null;
}

export function mergeAuthFlowInput(existing: AuthFlow, patch: AuthFlowPatch): UpsertAuthFlowInput {
  return {
    siteId: existing.siteId,
    twoFactorType:
      patch.twoFactorType !== undefined ? patch.twoFactorType : existing.twoFactorType,
    codeInputSelector:
      patch.codeInputSelector !== undefined ? patch.codeInputSelector : existing.codeInputSelector,
    codeSubmitSelector:
      patch.codeSubmitSelector !== undefined
        ? patch.codeSubmitSelector
        : existing.codeSubmitSelector,
    mailAccount: patch.mailAccount !== undefined ? patch.mailAccount : existing.mailAccount,
    mailSender: patch.mailSender !== undefined ? patch.mailSender : existing.mailSender,
    mailSubjectPattern:
      patch.mailSubjectPattern !== undefined
        ? patch.mailSubjectPattern
        : existing.mailSubjectPattern,
    codeRegex: patch.codeRegex !== undefined ? patch.codeRegex : existing.codeRegex,
    codeTtlSeconds:
      patch.codeTtlSeconds !== undefined ? patch.codeTtlSeconds : existing.codeTtlSeconds,
    rememberDevice:
      patch.rememberDevice !== undefined ? patch.rememberDevice : existing.rememberDevice,
    rememberDeviceSelector:
      patch.rememberDeviceSelector !== undefined
        ? patch.rememberDeviceSelector
        : existing.rememberDeviceSelector,
  };
}

export interface AuthFlowsRepo {
  get(siteId: number): AuthFlow;
  upsert(input: UpsertAuthFlowInput): AuthFlow;
}

interface AuthFlowRow {
  site_id: number;
  two_factor_type: string;
  code_input_selector: string | null;
  code_submit_selector: string | null;
  mail_account: string | null;
  mail_sender: string | null;
  mail_subject_pattern: string | null;
  code_regex: string | null;
  code_ttl_seconds: number;
  remember_device: number;
  remember_device_selector: string | null;
}

function defaultAuthFlow(siteId: number): AuthFlow {
  return {
    siteId,
    twoFactorType: 'none',
    codeInputSelector: null,
    codeSubmitSelector: null,
    mailAccount: null,
    mailSender: null,
    mailSubjectPattern: null,
    codeRegex: null,
    codeTtlSeconds: 300,
    rememberDevice: false,
    rememberDeviceSelector: null,
  };
}

function mapAuthFlowRow(row: AuthFlowRow): AuthFlow {
  return {
    siteId: row.site_id,
    twoFactorType: twoFactorTypeSchema.parse(row.two_factor_type),
    codeInputSelector: row.code_input_selector,
    codeSubmitSelector: row.code_submit_selector,
    mailAccount: row.mail_account,
    mailSender: row.mail_sender,
    mailSubjectPattern: row.mail_subject_pattern,
    codeRegex: row.code_regex,
    codeTtlSeconds: row.code_ttl_seconds,
    rememberDevice: row.remember_device === 1,
    rememberDeviceSelector: row.remember_device_selector,
  };
}

export function createAuthFlowsRepo(db: DatabaseSync): AuthFlowsRepo {
  const getStmt = db.prepare(`
    SELECT
      site_id,
      two_factor_type,
      code_input_selector,
      code_submit_selector,
      mail_account,
      mail_sender,
      mail_subject_pattern,
      code_regex,
      code_ttl_seconds,
      remember_device,
      remember_device_selector
    FROM site_auth_flows
    WHERE site_id = ?
  `);

  const upsertStmt = db.prepare(`
    INSERT INTO site_auth_flows (
      site_id,
      two_factor_type,
      code_input_selector,
      code_submit_selector,
      mail_account,
      mail_sender,
      mail_subject_pattern,
      code_regex,
      code_ttl_seconds,
      remember_device,
      remember_device_selector
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(site_id) DO UPDATE SET
      two_factor_type = excluded.two_factor_type,
      code_input_selector = excluded.code_input_selector,
      code_submit_selector = excluded.code_submit_selector,
      mail_account = excluded.mail_account,
      mail_sender = excluded.mail_sender,
      mail_subject_pattern = excluded.mail_subject_pattern,
      code_regex = excluded.code_regex,
      code_ttl_seconds = excluded.code_ttl_seconds,
      remember_device = excluded.remember_device,
      remember_device_selector = excluded.remember_device_selector
  `);

  function get(siteId: number): AuthFlow {
    const row = getStmt.get(siteId) as AuthFlowRow | undefined;
    return row ? mapAuthFlowRow(row) : defaultAuthFlow(siteId);
  }

  return {
    get,

    upsert(input: UpsertAuthFlowInput): AuthFlow {
      const parsed = upsertAuthFlowSchema.parse(input);
      upsertStmt.run(
        parsed.siteId,
        parsed.twoFactorType,
        parsed.codeInputSelector ?? null,
        parsed.codeSubmitSelector ?? null,
        parsed.mailAccount ?? null,
        parsed.mailSender ?? null,
        parsed.mailSubjectPattern ?? null,
        parsed.codeRegex ?? null,
        parsed.codeTtlSeconds,
        parsed.rememberDevice ? 1 : 0,
        parsed.rememberDeviceSelector ?? null,
      );
      return get(parsed.siteId);
    },
  };
}
