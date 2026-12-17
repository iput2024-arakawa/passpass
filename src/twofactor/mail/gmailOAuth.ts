import { execFile as execFileCallback } from 'node:child_process';
import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { promisify } from 'node:util';
import type { FetchFn } from './gmail.js';

const execFileAsync = promisify(execFileCallback);

export const GMAIL_READONLY_SCOPE = 'https://www.googleapis.com/auth/gmail.readonly';
const GOOGLE_AUTH_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth';
const GOOGLE_TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';
const DEFAULT_OAUTH_TIMEOUT_MS = 5 * 60 * 1000;

export interface PkceAndState {
  codeVerifier: string;
  codeChallenge: string;
  state: string;
}

export interface BuildGmailAuthUrlInput {
  clientId: string;
  redirectUri: string;
  state: string;
  codeChallenge: string;
}

export interface ExchangeGmailAuthCodeInput {
  clientId: string;
  clientSecret: string;
  code: string;
  codeVerifier: string;
  redirectUri: string;
}

export interface RunGmailOAuthLoopbackOptions {
  clientId: string;
  clientSecret: string;
  onAuthUrl?: (url: string) => void;
  openBrowser?: (url: string) => Promise<void>;
  fetchFn?: FetchFn;
  timeoutMs?: number;
}

export function generatePkceAndState(): PkceAndState {
  const codeVerifier = crypto.randomBytes(32).toString('base64url');
  const codeChallenge = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
  const state = crypto.randomBytes(16).toString('base64url');
  return { codeVerifier, codeChallenge, state };
}

export function buildGmailAuthUrl(input: BuildGmailAuthUrlInput): string {
  const url = new URL(GOOGLE_AUTH_ENDPOINT);
  url.searchParams.set('client_id', input.clientId);
  url.searchParams.set('redirect_uri', input.redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('scope', GMAIL_READONLY_SCOPE);
  url.searchParams.set('access_type', 'offline');
  url.searchParams.set('prompt', 'consent');
  url.searchParams.set('state', input.state);
  url.searchParams.set('code_challenge', input.codeChallenge);
  url.searchParams.set('code_challenge_method', 'S256');
  return url.toString();
}

export function parseOAuthCallback(
  requestUrl: string,
  expectedState: string,
): { code: string } {
  const parsed = new URL(requestUrl, 'http://127.0.0.1');
  const error = parsed.searchParams.get('error');
  if (error) {
    throw new Error('Google OAuth 認可がキャンセルまたは拒否されました');
  }

  const state = parsed.searchParams.get('state');
  if (!state) {
    throw new Error('OAuth state が不足しています');
  }

  const stateBuf = Buffer.from(state, 'utf8');
  const expectedBuf = Buffer.from(expectedState, 'utf8');
  if (stateBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(stateBuf, expectedBuf)) {
    throw new Error('OAuth state が一致しません');
  }

  const code = parsed.searchParams.get('code');
  if (!code || code.length === 0) {
    throw new Error('OAuth 認可コードが取得できませんでした');
  }

  return { code };
}

interface OAuthTokenExchangeResponse {
  refresh_token?: unknown;
}

export async function exchangeGmailAuthCode(
  input: ExchangeGmailAuthCodeInput,
  fetchFn: FetchFn = fetch,
): Promise<{ refreshToken: string }> {
  const params = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: input.clientId,
    client_secret: input.clientSecret,
    code: input.code,
    code_verifier: input.codeVerifier,
    redirect_uri: input.redirectUri,
  });

  let response: Response;
  try {
    response = await fetchFn(GOOGLE_TOKEN_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: params.toString(),
    });
  } catch {
    throw new Error('Google OAuth トークン交換に失敗しました');
  }

  if (!response.ok) {
    throw new Error(`Google OAuth トークン交換に失敗しました (HTTP ${response.status})`);
  }

  let payload: OAuthTokenExchangeResponse;
  try {
    payload = (await response.json()) as OAuthTokenExchangeResponse;
  } catch {
    throw new Error('Google OAuth トークン応答の解析に失敗しました');
  }

  if (typeof payload.refresh_token !== 'string' || payload.refresh_token.length === 0) {
    throw new Error('refresh_token が取得できませんでした');
  }

  return { refreshToken: payload.refresh_token };
}

async function defaultOpenBrowser(url: string): Promise<void> {
  try {
    await execFileAsync('open', [url]);
  } catch {
    // User can still open the printed URL manually
  }
}

export async function runGmailOAuthLoopback(
  options: RunGmailOAuthLoopbackOptions,
): Promise<{ refreshToken: string }> {
  const { codeVerifier, codeChallenge, state } = generatePkceAndState();
  const timeoutMs = options.timeoutMs ?? DEFAULT_OAUTH_TIMEOUT_MS;
  const openBrowser = options.openBrowser ?? defaultOpenBrowser;

  let resolveCode: ((code: string) => void) | null = null;
  let rejectCode: ((err: Error) => void) | null = null;

  const codePromise = new Promise<string>((resolve, reject) => {
    resolveCode = resolve;
    rejectCode = reject;
  });

  const server = http.createServer((req, res) => {
    const reqUrl = req.url ?? '/';
    const parsed = new URL(reqUrl, 'http://127.0.0.1');
    if (parsed.pathname !== '/callback') {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not found');
      return;
    }

    try {
      const { code } = parseOAuthCallback(reqUrl, state);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        '<!doctype html><html><body><p>認証を受け付けました。このタブを閉じてください。</p></body></html>',
      );
      resolveCode?.(code);
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        '<!doctype html><html><body><p>認証に失敗しました。CLI の出力を確認してください。</p></body></html>',
      );
      rejectCode?.(err instanceof Error ? err : new Error('OAuth コールバックの検証に失敗しました'));
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });

  const address = server.address() as AddressInfo | null;
  if (!address || typeof address.port !== 'number') {
    server.close();
    throw new Error('ローカル OAuth コールバックサーバーの起動に失敗しました');
  }

  const redirectUri = `http://127.0.0.1:${address.port}/callback`;
  const authUrl = buildGmailAuthUrl({
    clientId: options.clientId,
    redirectUri,
    state,
    codeChallenge,
  });

  const timer = setTimeout(() => {
    rejectCode?.(new Error('OAuth 認証がタイムアウトしました（5 分）'));
  }, timeoutMs);
  timer.unref();

  try {
    options.onAuthUrl?.(authUrl);
    await openBrowser(authUrl);
    const code = await codePromise;
    return await exchangeGmailAuthCode(
      {
        clientId: options.clientId,
        clientSecret: options.clientSecret,
        code,
        codeVerifier,
        redirectUri,
      },
      options.fetchFn,
    );
  } finally {
    clearTimeout(timer);
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  }
}
