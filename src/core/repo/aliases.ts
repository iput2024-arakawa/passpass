import type { DatabaseSync } from 'node:sqlite';
import { normalize } from '../normalize.js';

export interface SiteAlias {
  id: number;
  siteId: number;
  alias: string;
  aliasNormalized: string;
}

export interface AliasConflict {
  siteId: number;
  siteName: string;
  matchedBy: 'name' | 'alias';
  matchedValue: string;
}

export interface AliasesRepo {
  add(siteId: number, alias: string): SiteAlias;
  remove(id: number): boolean;
  remove(siteId: number, alias: string): boolean;
  listBySite(siteId: number): SiteAlias[];
  findConflicts(alias: string, exceptSiteId?: number): AliasConflict[];
}

interface AliasRow {
  id: number;
  site_id: number;
  alias: string;
  alias_normalized: string;
}

interface SiteNameConflictRow {
  site_id: number;
  site_name: string;
}

interface SiteAliasConflictRow {
  site_id: number;
  site_name: string;
  alias: string;
}

function mapAliasRow(row: AliasRow): SiteAlias {
  return {
    id: row.id,
    siteId: row.site_id,
    alias: row.alias,
    aliasNormalized: row.alias_normalized,
  };
}

export function createAliasesRepo(db: DatabaseSync): AliasesRepo {
  const insertStmt = db.prepare(`
    INSERT INTO site_aliases (site_id, alias, alias_normalized)
    VALUES (?, ?, ?)
  `);

  const deleteByIdStmt = db.prepare(`
    DELETE FROM site_aliases WHERE id = ?
  `);

  const deleteBySiteAndNormStmt = db.prepare(`
    DELETE FROM site_aliases WHERE site_id = ? AND alias_normalized = ?
  `);

  const listBySiteStmt = db.prepare(`
    SELECT id, site_id, alias, alias_normalized
    FROM site_aliases
    WHERE site_id = ?
    ORDER BY id ASC
  `);

  const nameConflictsAllStmt = db.prepare(`
    SELECT id AS site_id, name AS site_name
    FROM sites
    WHERE name_normalized = ?
    ORDER BY id ASC
  `);

  const nameConflictsExceptStmt = db.prepare(`
    SELECT id AS site_id, name AS site_name
    FROM sites
    WHERE name_normalized = ? AND id != ?
    ORDER BY id ASC
  `);

  const aliasConflictsAllStmt = db.prepare(`
    SELECT sa.site_id AS site_id, s.name AS site_name, sa.alias AS alias
    FROM site_aliases sa
    INNER JOIN sites s ON s.id = sa.site_id
    WHERE sa.alias_normalized = ?
    ORDER BY sa.site_id ASC, sa.id ASC
  `);

  const aliasConflictsExceptStmt = db.prepare(`
    SELECT sa.site_id AS site_id, s.name AS site_name, sa.alias AS alias
    FROM site_aliases sa
    INNER JOIN sites s ON s.id = sa.site_id
    WHERE sa.alias_normalized = ? AND sa.site_id != ?
    ORDER BY sa.site_id ASC, sa.id ASC
  `);

  function remove(id: number): boolean;
  function remove(siteId: number, alias: string): boolean;
  function remove(idOrSiteId: number, alias?: string): boolean {
    if (alias === undefined) {
      const result = deleteByIdStmt.run(idOrSiteId);
      return result.changes > 0;
    }
    const aliasNormalized = normalize(alias);
    const result = deleteBySiteAndNormStmt.run(idOrSiteId, aliasNormalized);
    return result.changes > 0;
  }

  return {
    add(siteId: number, alias: string): SiteAlias {
      if (alias.trim().length === 0) {
        throw new Error('Alias must not be empty');
      }
      const aliasNormalized = normalize(alias);
      if (aliasNormalized.length === 0) {
        throw new Error('Normalized alias must not be empty');
      }
      const result = insertStmt.run(siteId, alias, aliasNormalized);
      return {
        id: Number(result.lastInsertRowid),
        siteId,
        alias,
        aliasNormalized,
      };
    },

    remove,

    listBySite(siteId: number): SiteAlias[] {
      const rows = listBySiteStmt.all(siteId) as unknown as AliasRow[];
      return rows.map(mapAliasRow);
    },

    findConflicts(alias: string, exceptSiteId?: number): AliasConflict[] {
      const aliasNormalized = normalize(alias);
      if (aliasNormalized.length === 0) {
        return [];
      }

      const nameRows = (
        exceptSiteId === undefined
          ? nameConflictsAllStmt.all(aliasNormalized)
          : nameConflictsExceptStmt.all(aliasNormalized, exceptSiteId)
      ) as unknown as SiteNameConflictRow[];

      const aliasRows = (
        exceptSiteId === undefined
          ? aliasConflictsAllStmt.all(aliasNormalized)
          : aliasConflictsExceptStmt.all(aliasNormalized, exceptSiteId)
      ) as unknown as SiteAliasConflictRow[];

      const conflicts: AliasConflict[] = [];
      for (const row of nameRows) {
        conflicts.push({
          siteId: row.site_id,
          siteName: row.site_name,
          matchedBy: 'name',
          matchedValue: row.site_name,
        });
      }
      for (const row of aliasRows) {
        conflicts.push({
          siteId: row.site_id,
          siteName: row.site_name,
          matchedBy: 'alias',
          matchedValue: row.alias,
        });
      }

      return conflicts;
    },
  };
}
