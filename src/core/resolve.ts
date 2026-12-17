import type { DatabaseSync } from 'node:sqlite';
import { normalize } from './normalize.js';

export interface Candidate {
  siteId: number;
  name: string;
  aliases: string[];
  loginUrl: string;
}

export type ResolveStatus = 'single' | 'multiple' | 'none';

export interface ResolveResult {
  status: ResolveStatus;
  candidates: Candidate[];
  suggestions: Candidate[];
}

interface EnabledSiteRow {
  id: number;
  name: string;
  name_normalized: string;
  login_url: string;
}

interface EnabledAliasRow {
  site_id: number;
  alias: string;
  alias_normalized: string;
}

interface SiteSearchEntry {
  candidate: Candidate;
  normalizedValues: string[];
}

const MIN_PARTIAL_QUERY_LENGTH = 2;
const MIN_SUGGESTION_SIMILARITY = 0.5;
const MAX_SUGGESTIONS = 5;

function levenshteinDistance(a: readonly string[], b: readonly string[]): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) {
    return n;
  }
  if (n === 0) {
    return m;
  }

  let prev = new Array<number>(n + 1);
  let curr = new Array<number>(n + 1);
  for (let j = 0; j <= n; j += 1) {
    prev[j] = j;
  }

  for (let i = 1; i <= m; i += 1) {
    curr[0] = i;
    const ai = a[i - 1];
    for (let j = 1; j <= n; j += 1) {
      const cost = ai === b[j - 1] ? 0 : 1;
      const del = (prev[j] ?? 0) + 1;
      const ins = (curr[j - 1] ?? 0) + 1;
      const sub = (prev[j - 1] ?? 0) + cost;
      curr[j] = Math.min(del, ins, sub);
    }
    const tmp = prev;
    prev = curr;
    curr = tmp;
  }

  return prev[n] ?? 0;
}

function similarity(queryChars: readonly string[], target: string): number {
  const targetChars = Array.from(target);
  const maxLen = Math.max(queryChars.length, targetChars.length);
  if (maxLen === 0) {
    return 0;
  }
  const distance = levenshteinDistance(queryChars, targetChars);
  return 1 - distance / maxLen;
}

export function resolveSite(db: DatabaseSync, query: string): ResolveResult {
  const normalizedQuery = normalize(query);
  const queryChars = Array.from(normalizedQuery);
  if (queryChars.length === 0) {
    return { status: 'none', candidates: [], suggestions: [] };
  }

  const siteRows = db
    .prepare(
      `SELECT id, name, name_normalized, login_url
       FROM sites
       WHERE enabled = 1
       ORDER BY id ASC`,
    )
    .all() as unknown as EnabledSiteRow[];

  if (siteRows.length === 0) {
    return { status: 'none', candidates: [], suggestions: [] };
  }

  const aliasRows = db
    .prepare(
      `SELECT sa.site_id, sa.alias, sa.alias_normalized
       FROM site_aliases sa
       INNER JOIN sites s ON s.id = sa.site_id
       WHERE s.enabled = 1
       ORDER BY sa.site_id ASC, sa.id ASC`,
    )
    .all() as unknown as EnabledAliasRow[];

  const aliasesBySite = new Map<number, { aliases: string[]; normalized: string[] }>();
  for (const row of aliasRows) {
    let bucket = aliasesBySite.get(row.site_id);
    if (!bucket) {
      bucket = { aliases: [], normalized: [] };
      aliasesBySite.set(row.site_id, bucket);
    }
    bucket.aliases.push(row.alias);
    bucket.normalized.push(row.alias_normalized);
  }

  const entries: SiteSearchEntry[] = siteRows.map((row) => {
    const bucket = aliasesBySite.get(row.id);
    return {
      candidate: {
        siteId: row.id,
        name: row.name,
        aliases: bucket ? bucket.aliases : [],
        loginUrl: row.login_url,
      },
      normalizedValues: [row.name_normalized, ...(bucket ? bucket.normalized : [])],
    };
  });

  // 1. Exact match on normalized canonical name or normalized alias
  const exactMatches = entries
    .filter((entry) => entry.normalizedValues.some((val) => val === normalizedQuery))
    .map((entry) => entry.candidate);

  if (exactMatches.length > 0) {
    return {
      status: exactMatches.length === 1 ? 'single' : 'multiple',
      candidates: exactMatches,
      suggestions: [],
    };
  }

  // 2. Partial match (only if normalized query has at least 2 code points;
  //    reverse direction normalizedQuery.includes(val) also requires val >= 2 code points)
  if (queryChars.length >= MIN_PARTIAL_QUERY_LENGTH) {
    const partialMatches = entries
      .filter((entry) =>
        entry.normalizedValues.some(
          (val) =>
            val.length > 0 &&
            (val.includes(normalizedQuery) ||
              (Array.from(val).length >= MIN_PARTIAL_QUERY_LENGTH &&
                normalizedQuery.includes(val))),
        ),
      )
      .map((entry) => entry.candidate);

    if (partialMatches.length > 0) {
      return {
        status: partialMatches.length === 1 ? 'single' : 'multiple',
        candidates: partialMatches,
        suggestions: [],
      };
    }
  }

  // 3. Suggestions based on Levenshtein similarity >= 0.5, top 5 descending
  const scored: Array<{ candidate: Candidate; score: number }> = [];
  for (const entry of entries) {
    let bestScore = 0;
    for (const val of entry.normalizedValues) {
      const score = similarity(queryChars, val);
      if (score > bestScore) {
        bestScore = score;
      }
    }
    if (bestScore >= MIN_SUGGESTION_SIMILARITY) {
      scored.push({ candidate: entry.candidate, score: bestScore });
    }
  }

  scored.sort((a, b) => {
    if (b.score !== a.score) {
      return b.score - a.score;
    }
    return a.candidate.siteId - b.candidate.siteId;
  });

  return {
    status: 'none',
    candidates: [],
    suggestions: scored.slice(0, MAX_SUGGESTIONS).map((item) => item.candidate),
  };
}
