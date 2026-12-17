import type { DecryptedMailAccount, MailAccountsRepo } from '../../core/index.js';
import type { MailCodeQuery, MailCodeResult, MailReader } from './types.js';

export type FetchFn = typeof fetch;

export interface GmailReaderOptions {
  fetchFn?: FetchFn;
  now?: () => number;
}

interface CachedToken {
  accessToken: string;
  expiresAt: number;
}

interface TokenResponse {
  access_token?: unknown;
  expires_in?: unknown;
}

interface MessageListResponse {
  messages?: Array<{ id?: unknown }>;
}

interface GmailHeader {
  name?: unknown;
  value?: unknown;
}

interface GmailMessagePart {
  mimeType?: unknown;
  headers?: GmailHeader[];
  body?: { data?: unknown };
  parts?: GmailMessagePart[];
}

interface GmailFullMessage {
  id?: unknown;
  internalDate?: unknown;
  payload?: GmailMessagePart;
}

const GOOGLE_TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';
const GMAIL_API_BASE = 'https://gmail.googleapis.com/gmail/v1/users/me';
const TOKEN_REFRESH_BUFFER_MS = 60_000;
const SEARCH_AFTER_BUFFER_SEC = 60;
const INTERNAL_DATE_BUFFER_MS = 5_000;

function decodeBase64Url(data: string): string {
  const normalized = data.replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(normalized, 'base64').toString('utf8');
}

function stripHtmlTags(html: string): string {
  return html
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&#(\d+);/g, (_m, dec: string) => {
      const codePoint = Number(dec);
      return Number.isInteger(codePoint) ? String.fromCodePoint(codePoint) : '';
    });
}

function collectBodyParts(
  part: GmailMessagePart | undefined,
  plainTexts: string[],
  htmlTexts: string[],
): void {
  if (!part) {
    return;
  }
  const mimeType = typeof part.mimeType === 'string' ? part.mimeType.toLowerCase() : '';
  const data = typeof part.body?.data === 'string' ? part.body.data : null;

  if (data !== null) {
    if (mimeType === 'text/plain') {
      plainTexts.push(decodeBase64Url(data));
    } else if (mimeType === 'text/html') {
      htmlTexts.push(decodeBase64Url(data));
    }
  }

  if (Array.isArray(part.parts)) {
    for (const child of part.parts) {
      collectBodyParts(child, plainTexts, htmlTexts);
    }
  }
}

function extractMessageText(payload: GmailMessagePart | undefined): string {
  const plainTexts: string[] = [];
  const htmlTexts: string[] = [];
  collectBodyParts(payload, plainTexts, htmlTexts);

  if (plainTexts.length > 0) {
    return plainTexts.join('\n');
  }
  if (htmlTexts.length > 0) {
    return stripHtmlTags(htmlTexts.join('\n'));
  }
  return '';
}

function extractSubject(payload: GmailMessagePart | undefined): string {
  if (!payload || !Array.isArray(payload.headers)) {
    return '';
  }
  for (const header of payload.headers) {
    if (
      typeof header.name === 'string' &&
      header.name.toLowerCase() === 'subject' &&
      typeof header.value === 'string'
    ) {
      return header.value;
    }
  }
  return '';
}

export class GmailReader implements MailReader {
  private readonly mailAccounts: MailAccountsRepo;
  private readonly fetchFn: FetchFn;
  private readonly now: () => number;
  private readonly tokenCache = new Map<string, CachedToken>();

  constructor(mailAccounts: MailAccountsRepo, options: GmailReaderOptions = {}) {
    this.mailAccounts = mailAccounts;
    this.fetchFn = options.fetchFn ?? fetch;
    this.now = options.now ?? (() => Date.now());
  }

  private async getAccessToken(account: DecryptedMailAccount): Promise<string> {
    const cached = this.tokenCache.get(account.name);
    const current = this.now();
    if (cached && cached.expiresAt - TOKEN_REFRESH_BUFFER_MS > current) {
      return cached.accessToken;
    }

    const params = new URLSearchParams({
      grant_type: 'refresh_token',
      client_id: account.clientId,
      client_secret: account.clientSecret,
      refresh_token: account.refreshToken,
    });

    let response: Response;
    try {
      response = await this.fetchFn(GOOGLE_TOKEN_ENDPOINT, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: params.toString(),
      });
    } catch {
      throw new Error('Gmail アクセストークンの取得に失敗しました');
    }

    if (!response.ok) {
      throw new Error(`Gmail アクセストークンの取得に失敗しました (HTTP ${response.status})`);
    }

    let payload: TokenResponse;
    try {
      payload = (await response.json()) as TokenResponse;
    } catch {
      throw new Error('Gmail トークン応答の解析に失敗しました');
    }

    if (typeof payload.access_token !== 'string' || payload.access_token.length === 0) {
      throw new Error('Gmail アクセストークンが応答に含まれていません');
    }

    const expiresInSec =
      typeof payload.expires_in === 'number' && payload.expires_in > 0 ? payload.expires_in : 3600;
    this.tokenCache.set(account.name, {
      accessToken: payload.access_token,
      expiresAt: current + expiresInSec * 1000,
    });

    return payload.access_token;
  }

  async findCode(q: MailCodeQuery): Promise<MailCodeResult | null> {
    const account = this.mailAccounts.getDecrypted(q.account);
    if (!account) {
      throw new Error('指定されたメールアカウントが見つかりません');
    }

    let regex: RegExp;
    try {
      regex = new RegExp(q.codeRegex);
    } catch {
      throw new Error('codeRegex が不正です');
    }

    const accessToken = await this.getAccessToken(account);
    const afterEpochSec = Math.floor(q.receivedAfter.getTime() / 1000) - SEARCH_AFTER_BUFFER_SEC;
    const searchQuery = `from:${q.sender} after:${afterEpochSec}`;
    const listUrl = `${GMAIL_API_BASE}/messages?q=${encodeURIComponent(searchQuery)}`;

    let listResponse: Response;
    try {
      listResponse = await this.fetchFn(listUrl, {
        method: 'GET',
        headers: { Authorization: `Bearer ${accessToken}` },
      });
    } catch {
      throw new Error('Gmail メッセージ一覧の取得に失敗しました');
    }

    if (!listResponse.ok) {
      throw new Error(`Gmail メッセージ一覧の取得に失敗しました (HTTP ${listResponse.status})`);
    }

    let listJson: MessageListResponse;
    try {
      listJson = (await listResponse.json()) as MessageListResponse;
    } catch {
      throw new Error('Gmail メッセージ一覧の解析に失敗しました');
    }

    const excluded = new Set(q.excludeMessageIds);
    const messageIds = (listJson.messages ?? [])
      .map((item) => (typeof item.id === 'string' ? item.id : null))
      .filter((id): id is string => id !== null && !excluded.has(id));

    if (messageIds.length === 0) {
      return null;
    }

    const minInternalDateMs = q.receivedAfter.getTime() - INTERNAL_DATE_BUFFER_MS;
    const fetchedMessages: Array<{ id: string; internalDateMs: number; payload?: GmailMessagePart }> =
      [];

    for (const id of messageIds) {
      const msgUrl = `${GMAIL_API_BASE}/messages/${encodeURIComponent(id)}?format=full`;
      let msgResponse: Response;
      try {
        msgResponse = await this.fetchFn(msgUrl, {
          method: 'GET',
          headers: { Authorization: `Bearer ${accessToken}` },
        });
      } catch {
        throw new Error('Gmail メッセージの取得に失敗しました');
      }

      if (!msgResponse.ok) {
        throw new Error(`Gmail メッセージの取得に失敗しました (HTTP ${msgResponse.status})`);
      }

      let msgJson: GmailFullMessage;
      try {
        msgJson = (await msgResponse.json()) as GmailFullMessage;
      } catch {
        throw new Error('Gmail メッセージの解析に失敗しました');
      }

      const internalDateMs =
        typeof msgJson.internalDate === 'string' || typeof msgJson.internalDate === 'number'
          ? Number(msgJson.internalDate)
          : NaN;
      if (!Number.isFinite(internalDateMs) || internalDateMs < minInternalDateMs) {
        continue;
      }

      fetchedMessages.push({
        id: typeof msgJson.id === 'string' ? msgJson.id : id,
        internalDateMs,
        payload: msgJson.payload,
      });
    }

    // Check newest messages first
    fetchedMessages.sort((a, b) => b.internalDateMs - a.internalDateMs);

    const subjectFilter =
      q.subjectContains !== undefined && q.subjectContains !== null && q.subjectContains.length > 0
        ? q.subjectContains.toLowerCase()
        : null;

    for (const message of fetchedMessages) {
      if (subjectFilter !== null) {
        const subject = extractSubject(message.payload);
        if (!subject.toLowerCase().includes(subjectFilter)) {
          continue;
        }
      }

      const bodyText = extractMessageText(message.payload);
      const match = regex.exec(bodyText);
      if (match) {
        const code = match[1] ?? match[0];
        if (code && code.length > 0) {
          return { code, messageId: message.id };
        }
      }
    }

    return null;
  }
}
