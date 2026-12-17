import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { MASTER_KEY_ENV_VAR, openCore, type Core } from '../src/core/index.js';
import { createWebServer, type RunningWebServer } from '../src/web/server.js';

function extractCsrfToken(html: string): string {
  const match = /name="_csrf"\s+value="([^"]+)"/.exec(html);
  if (!match?.[1]) {
    throw new Error('CSRF token not found in HTML');
  }
  return match[1];
}

function extractSessionCookie(res: Response): string {
  const setCookie = res.headers.get('set-cookie') ?? '';
  const match = /(pass_pass_session=[^;]+)/.exec(setCookie);
  if (!match?.[1]) {
    throw new Error('Session cookie not found');
  }
  return match[1];
}

async function rawHttpRequest(options: {
  port: number;
  path: string;
  hostHeader: string;
}): Promise<{ statusCode: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: options.port,
        path: options.path,
        method: 'GET',
        headers: { Host: options.hostHeader },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', reject);
    req.end();
  });
}

describe('local web admin UI', () => {
  let tmpDir: string;
  let originalHomeEnv: string | undefined;
  let originalMasterKey: string | undefined;
  let core: Core;
  let server: RunningWebServer;

  beforeEach(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pass-pass-web-test-'));
    originalHomeEnv = process.env.PASS_PASS_HOME;
    originalMasterKey = process.env[MASTER_KEY_ENV_VAR];
    process.env.PASS_PASS_HOME = path.join(tmpDir, 'home');
    process.env[MASTER_KEY_ENV_VAR] = crypto.randomBytes(32).toString('base64');

    core = await openCore();
    server = await createWebServer({ core, port: 0 });
  });

  afterEach(async () => {
    await server.close();
    core.close();
    if (originalHomeEnv === undefined) {
      delete process.env.PASS_PASS_HOME;
    } else {
      process.env.PASS_PASS_HOME = originalHomeEnv;
    }
    if (originalMasterKey === undefined) {
      delete process.env[MASTER_KEY_ENV_VAR];
    } else {
      process.env[MASTER_KEY_ENV_VAR] = originalMasterKey;
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  async function authenticate(): Promise<string> {
    const res = await fetch(server.authUrl, { redirect: 'manual' });
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toBe('/');
    const setCookie = res.headers.get('set-cookie') ?? '';
    expect(setCookie).toContain('HttpOnly');
    expect(setCookie).toContain('SameSite=Strict');
    expect(setCookie).toContain('Path=/');
    return extractSessionCookie(res);
  }

  it('enforces one-time token auth, 401 without cookie, Host header 400, CSRF/Origin 403, and security headers', async () => {
    // 1. Unauthenticated request -> 401 with security headers
    const unauth = await fetch(`${server.url}/`, { redirect: 'manual' });
    expect(unauth.status).toBe(401);
    expect(await unauth.text()).toContain('pass-pass web');
    expect(unauth.headers.get('content-security-policy')).toContain("default-src 'self'");
    expect(unauth.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(unauth.headers.get('x-content-type-options')).toBe('nosniff');
    expect(unauth.headers.get('referrer-policy')).toBe('no-referrer');
    expect(unauth.headers.get('cache-control')).toBe('no-store');

    // 2. Wrong token -> 401
    const wrongToken = await fetch(`${server.url}/auth?token=wrong-token`, {
      redirect: 'manual',
    });
    expect(wrongToken.status).toBe(401);

    // 3. Valid token -> 302 with session cookie; reusing same token -> 401
    const cookie = await authenticate();
    const reuseToken = await fetch(server.authUrl, { redirect: 'manual' });
    expect(reuseToken.status).toBe(401);

    // 4. DNS rebinding check: wrong Host header -> 400
    const badHost = await rawHttpRequest({
      port: server.port,
      path: '/',
      hostHeader: `evil.example:${server.port}`,
    });
    expect(badHost.statusCode).toBe(400);

    // 5. CSRF missing / mismatched / wrong Origin -> 403
    const formPageRes = await fetch(`${server.url}/sites/new`, {
      headers: { Cookie: cookie },
    });
    const csrfToken = extractCsrfToken(await formPageRes.text());

    const noCsrf = await fetch(`${server.url}/sites/new`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        Cookie: cookie,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ name: 'Test' }).toString(),
    });
    expect(noCsrf.status).toBe(403);

    const badCsrf = await fetch(`${server.url}/sites/new`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        Cookie: cookie,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ _csrf: 'wrong-csrf', name: 'Test' }).toString(),
    });
    expect(badCsrf.status).toBe(403);

    const badOrigin = await fetch(`${server.url}/sites/new`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        Cookie: cookie,
        Origin: 'https://attacker.example',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ _csrf: csrfToken, name: 'Test' }).toString(),
    });
    expect(badOrigin.status).toBe(403);
  });

  it('supports site add -> list -> edit -> disable, preserves form values on validation error, and escapes XSS', async () => {
    const cookie = await authenticate();
    const newPage = await fetch(`${server.url}/sites/new`, { headers: { Cookie: cookie } });
    const csrf = extractCsrfToken(await newPage.text());

    // Validation error (http URL) -> 400 and preserves input values
    const invalidRes = await fetch(`${server.url}/sites/new`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        Cookie: cookie,
        Origin: server.url,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        _csrf: csrf,
        name: 'Draft Site Name',
        loginUrl: 'http://insecure.example.com/login',
        allowedDomains: 'example.com',
        usernameSelector: '#u',
        passwordSelector: '#p',
        submitSelector: '#s',
        usagePolicy: 'normal',
      }).toString(),
    });
    expect(invalidRes.status).toBe(400);
    const invalidHtml = await invalidRes.text();
    expect(invalidHtml).toContain('Draft Site Name');
    expect(invalidHtml).toContain('http://insecure.example.com/login');

    // Valid site with XSS payload in name
    const xssName = '<script>alert(1)</script>';
    const addRes = await fetch(`${server.url}/sites/new`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        Cookie: cookie,
        Origin: server.url,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        _csrf: csrf,
        name: xssName,
        loginUrl: 'https://login.example.com/signin',
        allowedDomains: 'example.com\nlogin.example.com',
        usernameSelector: '#u',
        passwordSelector: '#p',
        submitSelector: '#s',
        usagePolicy: 'normal',
      }).toString(),
    });
    expect(addRes.status).toBe(303);
    expect(addRes.headers.get('location')).toBe('/sites/1');

    // Site list shows escaped site name (NEVER raw <script>)
    const listRes = await fetch(`${server.url}/`, { headers: { Cookie: cookie } });
    const listHtml = await listRes.text();
    expect(listHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(listHtml).not.toContain(xssName);

    // Edit site
    const editRes = await fetch(`${server.url}/sites/1/edit`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        Cookie: cookie,
        Origin: server.url,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        _csrf: csrf,
        name: 'Clean Bank Name',
        loginUrl: 'https://login.example.com/signin',
        allowedDomains: 'example.com',
        usernameSelector: '#user2',
        passwordSelector: '#pass2',
        submitSelector: '#go2',
        usagePolicy: 'confirm',
      }).toString(),
    });
    expect(editRes.status).toBe(303);

    const detailHtml = await (
      await fetch(`${server.url}/sites/1`, { headers: { Cookie: cookie } })
    ).text();
    expect(detailHtml).toContain('Clean Bank Name');
    expect(detailHtml).toContain('#user2');
    expect(detailHtml).toContain('confirm');

    // Disable site via toggle
    const toggleRes = await fetch(`${server.url}/sites/1/toggle`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        Cookie: cookie,
        Origin: server.url,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        _csrf: csrf,
        returnTo: '/?show_disabled=0',
      }).toString(),
    });
    expect(toggleRes.status).toBe(303);

    const enabledOnlyHtml = await (
      await fetch(`${server.url}/?show_disabled=0`, { headers: { Cookie: cookie } })
    ).text();
    expect(enabledOnlyHtml).not.toContain('Clean Bank Name');

    const withDisabledHtml = await (
      await fetch(`${server.url}/?show_disabled=1`, { headers: { Cookie: cookie } })
    ).text();
    expect(withDisabledHtml).toContain('Clean Bank Name');
  });

  it('never displays password or TOTP secret on any page (save, error redisplay, detail, list, audit)', async () => {
    const cookie = await authenticate();
    const site = core.sites.create({
      name: 'Secret Web Site',
      loginUrl: 'https://secret.example.com/login',
      allowedDomains: ['secret.example.com'],
      loginConfig: {
        usernameSelector: '#u',
        passwordSelector: '#p',
        submitSelector: '#s',
      },
    });

    const credPage = await fetch(`${server.url}/sites/${site.id}/credentials/new`, {
      headers: { Cookie: cookie },
    });
    const csrf = extractCsrfToken(await credPage.text());

    const secretPass = 'WebUiUltraSecretPass!42';
    const secretTotp = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    // 1. Validation error (mismatch) -> neither password nor TOTP secret echoed back
    const mismatchRes = await fetch(`${server.url}/sites/${site.id}/credentials/new`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        Cookie: cookie,
        Origin: server.url,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        _csrf: csrf,
        label: 'work',
        username: 'alice@secret.example.com',
        password: secretPass,
        passwordConfirm: 'different-password',
        totpSecret: secretTotp,
      }).toString(),
    });
    expect(mismatchRes.status).toBe(400);
    const mismatchHtml = await mismatchRes.text();
    expect(mismatchHtml).toContain('alice@secret.example.com');
    expect(mismatchHtml).not.toContain(secretPass);
    expect(mismatchHtml).not.toContain('different-password');
    expect(mismatchHtml).not.toContain(secretTotp);

    // 2. Valid credential save
    const saveRes = await fetch(`${server.url}/sites/${site.id}/credentials/new`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        Cookie: cookie,
        Origin: server.url,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({
        _csrf: csrf,
        label: 'work',
        username: 'alice@secret.example.com',
        password: secretPass,
        passwordConfirm: secretPass,
        totpSecret: secretTotp,
      }).toString(),
    });
    expect(saveRes.status).toBe(303);

    // 3. Check all pages never contain password or TOTP secret
    for (const p of ['/', `/sites/${site.id}`, `/sites/${site.id}/credentials/new?label=work`, '/audit']) {
      const htmlText = await (
        await fetch(`${server.url}${p}`, { headers: { Cookie: cookie } })
      ).text();
      expect(htmlText).not.toContain(secretPass);
      expect(htmlText).not.toContain(secretTotp);
    }
  });

  it('blocks conflicting alias without force and allows with force=1, and filters audit logs', async () => {
    const cookie = await authenticate();

    const s1 = core.sites.create({
      name: '楽天銀行',
      loginUrl: 'https://rakuten.example.com/login',
      allowedDomains: ['rakuten.example.com'],
      loginConfig: { usernameSelector: '#u', passwordSelector: '#p', submitSelector: '#s' },
    });
    const s2 = core.sites.create({
      name: 'みずほ銀行',
      loginUrl: 'https://mizuho.example.com/login',
      allowedDomains: ['mizuho.example.com'],
      loginConfig: { usernameSelector: '#u', passwordSelector: '#p', submitSelector: '#s' },
    });

    const detailRes = await fetch(`${server.url}/sites/${s1.id}`, {
      headers: { Cookie: cookie },
    });
    const csrf = extractCsrfToken(await detailRes.text());

    // Conflict with s2 canonical name -> 409, not added, shows "それでも追加"
    const conflictRes = await fetch(`${server.url}/sites/${s1.id}/aliases`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        Cookie: cookie,
        Origin: server.url,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ _csrf: csrf, alias: 'ミズホ銀行' }).toString(),
    });
    expect(conflictRes.status).toBe(409);
    const conflictHtml = await conflictRes.text();
    expect(conflictHtml).toContain('みずほ銀行');
    expect(conflictHtml).toContain('それでも追加');
    expect(core.aliases.listBySite(s1.id)).toEqual([]);

    // Resubmit with force=1 -> added
    const forceRes = await fetch(`${server.url}/sites/${s1.id}/aliases`, {
      method: 'POST',
      redirect: 'manual',
      headers: {
        Cookie: cookie,
        Origin: server.url,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ _csrf: csrf, alias: 'ミズホ銀行', force: '1' }).toString(),
    });
    expect(forceRes.status).toBe(303);
    expect(core.aliases.listBySite(s1.id).map((a) => a.alias)).toEqual(['ミズホ銀行']);

    // Add AI audit log for s2 to test filtering
    core.audit.log({
      actor: 'ai',
      action: 'login',
      siteId: s2.id,
      result: 'ok',
      detail: 'logged in',
    });

    // Filter by actor=ai & action=login
    const auditAiHtml = await (
      await fetch(`${server.url}/audit?actor=ai&action=login`, { headers: { Cookie: cookie } })
    ).text();
    expect(auditAiHtml).toContain('みずほ銀行');
    expect(auditAiHtml).not.toContain('alias.add');

    // Filter by site_id=s1.id
    const auditS1Html = await (
      await fetch(`${server.url}/audit?site_id=${s1.id}`, { headers: { Cookie: cookie } })
    ).text();
    expect(auditS1Html).toContain('alias.add');
    expect(auditS1Html).not.toContain('logged in');
  });
});
