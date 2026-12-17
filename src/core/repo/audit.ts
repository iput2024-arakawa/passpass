import type { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';

export const auditActorSchema = z.enum(['ai', 'admin']);
export type AuditActor = z.infer<typeof auditActorSchema>;

export interface AuditLogInput {
  at?: string;
  actor: AuditActor;
  action: string;
  siteId?: number | null;
  result: string;
  detail?: string | null;
}

export interface AuditLogEntry {
  id: number;
  at: string;
  actor: AuditActor;
  action: string;
  siteId: number | null;
  result: string;
  detail: string | null;
}

export interface AuditQueryOptions {
  limit?: number;
  actor?: AuditActor;
  action?: string;
  siteId?: number;
}

export interface AuditRepo {
  log(input: AuditLogInput): AuditLogEntry;
  list(limit?: number): AuditLogEntry[];
  query(options?: AuditQueryOptions): AuditLogEntry[];
  listRecentBySiteAction(
    siteId: number,
    actor: AuditActor,
    action: string,
    sinceIso: string,
  ): AuditLogEntry[];
}

interface AuditLogRow {
  id: number;
  at: string;
  actor: string;
  action: string;
  site_id: number | null;
  result: string;
  detail: string | null;
}

const SENSITIVE_KV_PATTERN =
  /\b(password|passwd|totp_?secret|secret|code|cookie|set-cookie|token|authorization|master_?key)\s*[:=]\s*\S+/gi;

function sanitizeDetail(detail: string | null | undefined): string | null {
  if (detail === undefined || detail === null) {
    return null;
  }
  return detail.replace(SENSITIVE_KV_PATTERN, '$1=[REDACTED]');
}

function mapAuditRow(row: AuditLogRow): AuditLogEntry {
  return {
    id: row.id,
    at: row.at,
    actor: auditActorSchema.parse(row.actor),
    action: row.action,
    siteId: row.site_id,
    result: row.result,
    detail: row.detail,
  };
}

export function createAuditRepo(db: DatabaseSync): AuditRepo {
  const insertStmt = db.prepare(`
    INSERT INTO audit_logs (at, actor, action, site_id, result, detail)
    VALUES (?, ?, ?, ?, ?, ?)
  `);

  const listStmt = db.prepare(`
    SELECT id, at, actor, action, site_id, result, detail
    FROM audit_logs
    ORDER BY id DESC
    LIMIT ?
  `);

  const queryFilteredStmt = db.prepare(`
    SELECT id, at, actor, action, site_id, result, detail
    FROM audit_logs
    WHERE (? IS NULL OR actor = ?)
      AND (? IS NULL OR action = ?)
      AND (? IS NULL OR site_id = ?)
    ORDER BY id DESC
    LIMIT ?
  `);

  const listRecentBySiteActionStmt = db.prepare(`
    SELECT id, at, actor, action, site_id, result, detail
    FROM audit_logs
    WHERE site_id = ? AND actor = ? AND action = ? AND at >= ?
    ORDER BY at ASC, id ASC
  `);

  return {
    log(input: AuditLogInput): AuditLogEntry {
      const actor = auditActorSchema.parse(input.actor);
      if (input.action.trim().length === 0) {
        throw new Error('Audit action must not be empty');
      }
      if (input.result.trim().length === 0) {
        throw new Error('Audit result must not be empty');
      }
      const at = input.at ?? new Date().toISOString();
      const siteId = input.siteId ?? null;
      const detail = sanitizeDetail(input.detail);

      const res = insertStmt.run(at, actor, input.action, siteId, input.result, detail);
      return {
        id: Number(res.lastInsertRowid),
        at,
        actor,
        action: input.action,
        siteId,
        result: input.result,
        detail,
      };
    },

    list(limit: number = 100): AuditLogEntry[] {
      if (!Number.isInteger(limit) || limit <= 0) {
        throw new Error('Audit list limit must be a positive integer');
      }
      const rows = listStmt.all(limit) as unknown as AuditLogRow[];
      return rows.map(mapAuditRow);
    },

    query(options: AuditQueryOptions = {}): AuditLogEntry[] {
      const limit = options.limit ?? 100;
      if (!Number.isInteger(limit) || limit <= 0) {
        throw new Error('Audit query limit must be a positive integer');
      }
      const actor = options.actor !== undefined ? auditActorSchema.parse(options.actor) : null;
      const action =
        options.action !== undefined && options.action.trim().length > 0
          ? options.action.trim()
          : null;
      const siteId = options.siteId !== undefined ? options.siteId : null;

      const rows = queryFilteredStmt.all(
        actor,
        actor,
        action,
        action,
        siteId,
        siteId,
        limit,
      ) as unknown as AuditLogRow[];
      return rows.map(mapAuditRow);
    },

    listRecentBySiteAction(
      siteId: number,
      actor: AuditActor,
      action: string,
      sinceIso: string,
    ): AuditLogEntry[] {
      const validatedActor = auditActorSchema.parse(actor);
      const rows = listRecentBySiteActionStmt.all(
        siteId,
        validatedActor,
        action,
        sinceIso,
      ) as unknown as AuditLogRow[];
      return rows.map(mapAuditRow);
    },
  };
}
