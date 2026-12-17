import type { LoginResult } from '../browser/sessionManager.js';
import type {
  AliasConflict,
  AuditLogEntry,
  AuthFlow,
  CredentialSummary,
  MailAccountSummary,
  Site,
  SiteAlias,
  TwoFactorType,
  UsagePolicy,
} from '../core/index.js';
import { html, type RawHtml } from './html.js';

const USAGE_POLICIES: readonly UsagePolicy[] = ['normal', 'read_only', 'confirm', 'disabled'];
const TWO_FACTOR_TYPES: readonly TwoFactorType[] = [
  'none',
  'totp',
  'email_code_server',
  'email_code_ai',
  'sms_code',
  'push',
  'manual',
];

function layout(title: string, body: RawHtml, showNav = true): string {
  return html`<!doctype html>
<html lang="ja">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${title} - pass-pass</title>
  <link rel="stylesheet" href="/static/style.css" />
</head>
<body>
  ${showNav
    ? html`<header>
    <a class="brand" href="/">pass-pass 管理画面</a>
    <nav>
      <a href="/">サイト一覧</a>
      <a href="/mail">メールアカウント</a>
      <a href="/audit">監査ログ</a>
    </nav>
  </header>`
    : ''}
  <main>
    ${body}
  </main>
</body>
</html>`.toString();
}

function csrfInput(csrfToken: string): RawHtml {
  return html`<input type="hidden" name="_csrf" value="${csrfToken}" />`;
}

export function renderUnauthorizedPage(message = 'pass-pass web を起動し直してください。'): string {
  return layout(
    '認証が必要です',
    html`<div class="card">
      <h1>認証が必要です</h1>
      <div class="alert alert-error">${message}</div>
      <p class="muted">ローカル管理画面を開くには、ターミナルで <code>pass-pass web</code> を実行し、表示された URL からアクセスしてください。</p>
    </div>`,
    false,
  );
}

export function renderErrorPage(title: string, message: string): string {
  return layout(
    title,
    html`<div class="card">
      <h1>${title}</h1>
      <div class="alert alert-error">${message}</div>
      <p><a class="btn" href="/">サイト一覧へ戻る</a></p>
    </div>`,
  );
}

export interface SiteListRow {
  site: Site;
  aliases: string[];
  twoFactorType: TwoFactorType;
}

export function renderSiteListPage(
  rows: readonly SiteListRow[],
  showDisabled: boolean,
  csrfToken: string,
): string {
  return layout(
    'サイト一覧',
    html`<div class="toolbar">
      <h1>サイト一覧</h1>
      <div class="actions">
        ${showDisabled
          ? html`<a class="btn" href="/?show_disabled=0">無効サイトを隠す</a>`
          : html`<a class="btn" href="/?show_disabled=1">無効サイトも表示</a>`}
        <a class="btn btn-primary" href="/sites/new">サイトを追加</a>
      </div>
    </div>
    <div class="card">
      ${rows.length === 0
        ? html`<p class="muted">登録されているサイトはありません。</p>`
        : html`<table>
            <thead>
              <tr>
                <th>ID</th>
                <th>正式名称</th>
                <th>別名</th>
                <th>ログイン URL</th>
                <th>ポリシー</th>
                <th>2FA 方式</th>
                <th>状態</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${rows.map(
                (row) => html`<tr class="${row.site.enabled ? '' : 'disabled-row'}">
                  <td>${row.site.id}</td>
                  <td><a href="/sites/${row.site.id}">${row.site.name}</a></td>
                  <td>${row.aliases.length > 0 ? row.aliases.join(', ') : '-'}</td>
                  <td><code>${row.site.loginUrl}</code></td>
                  <td>${row.site.usagePolicy}</td>
                  <td>${row.twoFactorType}</td>
                  <td>
                    <span class="badge ${row.site.enabled ? 'badge-ok' : 'badge-muted'}">
                      ${row.site.enabled ? '有効' : '無効'}
                    </span>
                  </td>
                  <td class="actions">
                    <a class="btn btn-sm" href="/sites/${row.site.id}">詳細</a>
                    <a class="btn btn-sm" href="/sites/${row.site.id}/edit">編集</a>
                    <form class="inline-form" method="POST" action="/sites/${row.site.id}/toggle">
                      ${csrfInput(csrfToken)}
                      <input type="hidden" name="returnTo" value="${showDisabled ? '/?show_disabled=1' : '/?show_disabled=0'}" />
                      <button class="btn-sm" type="submit">${row.site.enabled ? '無効化' : '有効化'}</button>
                    </form>
                  </td>
                </tr>`,
              )}
            </tbody>
          </table>`}
    </div>`,
  );
}

export interface SiteFormValues {
  name: string;
  loginUrl: string;
  allowedDomainsText: string;
  usernameSelector: string;
  passwordSelector: string;
  submitSelector: string;
  successSelector: string;
  successUrlPattern: string;
  twoFactorSelector: string;
  usagePolicy: string;
}

export function renderSiteFormPage(params: {
  mode: 'create' | 'edit';
  siteId?: number;
  values: SiteFormValues;
  error?: string;
  csrfToken: string;
}): string {
  const isEdit = params.mode === 'edit';
  const title = isEdit ? `サイト編集 (#${params.siteId})` : 'サイトを追加';
  const action = isEdit ? `/sites/${params.siteId}/edit` : '/sites/new';
  const backUrl = isEdit ? `/sites/${params.siteId}` : '/';

  return layout(
    title,
    html`<div class="toolbar">
      <h1>${title}</h1>
      <a class="btn" href="${backUrl}">戻る</a>
    </div>
    <div class="card">
      ${params.error ? html`<div class="alert alert-error">${params.error}</div>` : ''}
      <form method="POST" action="${action}">
        ${csrfInput(params.csrfToken)}
        <div class="form-grid">
          <div class="field">
            <label for="name">正式名称（必須）</label>
            <input id="name" name="name" type="text" value="${params.values.name}" required />
          </div>
          <div class="field">
            <label for="usagePolicy">利用ポリシー</label>
            <select id="usagePolicy" name="usagePolicy">
              ${USAGE_POLICIES.map(
                (policy) =>
                  html`<option value="${policy}" ${params.values.usagePolicy === policy ? 'selected' : ''}>${policy}</option>`,
              )}
            </select>
          </div>
        </div>
        <div class="field">
          <label for="loginUrl">ログイン URL（HTTPS 必須）</label>
          <input id="loginUrl" name="loginUrl" type="url" value="${params.values.loginUrl}" required />
        </div>
        <div class="field">
          <label for="allowedDomains">許可ドメイン（1 行につき 1 ドメイン）</label>
          <textarea id="allowedDomains" name="allowedDomains" required>${params.values.allowedDomainsText}</textarea>
          <div class="help">例: example.com（サブドメインも許可されます）</div>
        </div>
        <div class="form-grid">
          <div class="field">
            <label for="usernameSelector">ユーザー名入力欄セレクタ（必須）</label>
            <input id="usernameSelector" name="usernameSelector" type="text" value="${params.values.usernameSelector}" required />
          </div>
          <div class="field">
            <label for="passwordSelector">パスワード入力欄セレクタ（必須）</label>
            <input id="passwordSelector" name="passwordSelector" type="text" value="${params.values.passwordSelector}" required />
          </div>
          <div class="field">
            <label for="submitSelector">送信ボタンセレクタ（必須）</label>
            <input id="submitSelector" name="submitSelector" type="text" value="${params.values.submitSelector}" required />
          </div>
          <div class="field">
            <label for="successSelector">ログイン成功要素セレクタ（任意）</label>
            <input id="successSelector" name="successSelector" type="text" value="${params.values.successSelector}" />
          </div>
          <div class="field">
            <label for="successUrlPattern">ログイン成功 URL 正規表現（任意）</label>
            <input id="successUrlPattern" name="successUrlPattern" type="text" value="${params.values.successUrlPattern}" />
          </div>
          <div class="field">
            <label for="twoFactorSelector">2FA 画面検出セレクタ（任意）</label>
            <input id="twoFactorSelector" name="twoFactorSelector" type="text" value="${params.values.twoFactorSelector}" />
          </div>
        </div>
        <div class="actions">
          <button class="btn-primary" type="submit">${isEdit ? '更新する' : '登録する'}</button>
          <a class="btn" href="${backUrl}">キャンセル</a>
        </div>
      </form>
    </div>`,
  );
}

export interface TwoFactorFormValues {
  twoFactorType: string;
  codeInputSelector: string;
  codeSubmitSelector: string;
  mailAccount: string;
  mailSender: string;
  mailSubjectPattern: string;
  codeRegex: string;
  codeTtlSeconds: string;
  rememberDevice: boolean;
  rememberDeviceSelector: string;
}

export function authFlowToFormValues(flow: AuthFlow): TwoFactorFormValues {
  return {
    twoFactorType: flow.twoFactorType,
    codeInputSelector: flow.codeInputSelector ?? '',
    codeSubmitSelector: flow.codeSubmitSelector ?? '',
    mailAccount: flow.mailAccount ?? '',
    mailSender: flow.mailSender ?? '',
    mailSubjectPattern: flow.mailSubjectPattern ?? '',
    codeRegex: flow.codeRegex ?? '',
    codeTtlSeconds: String(flow.codeTtlSeconds),
    rememberDevice: flow.rememberDevice,
    rememberDeviceSelector: flow.rememberDeviceSelector ?? '',
  };
}

export function renderSiteDetailPage(params: {
  site: Site;
  aliases: readonly SiteAlias[];
  credentials: readonly CredentialSummary[];
  authFlow: AuthFlow;
  mailAccounts: readonly MailAccountSummary[];
  csrfToken: string;
  aliasInput?: string;
  aliasError?: string;
  aliasConflicts?: readonly AliasConflict[];
  twoFactorValues?: TwoFactorFormValues;
  twoFactorError?: string;
  loginTestResult?: LoginResult;
  loginTestError?: string;
  loginTest2faSessionId?: string;
}): string {
  const tfValues = params.twoFactorValues ?? authFlowToFormValues(params.authFlow);
  const { site } = params;

  const renderLoginTestOutcome = (): RawHtml => {
    if (params.loginTestError) {
      return html`<div class="alert alert-error">${params.loginTestError}</div>`;
    }
    if (!params.loginTestResult) {
      return html``;
    }
    const r = params.loginTestResult;
    if (r.status === 'logged_in') {
      return html`<div class="alert alert-ok">結果: <strong>logged_in</strong>（アカウント: ${r.account}）</div>`;
    }
    if (r.status === '2fa_required') {
      return html`<div class="alert alert-warn">
        結果: <strong>2fa_required</strong>（方式: ${r.method}）
        ${r.hint?.mailSender ? html` / 送信元: ${r.hint.mailSender}` : ''}
        ${r.hint?.mailSubject ? html` / 件名: ${r.hint.mailSubject}` : ''}
      </div>
      ${params.loginTest2faSessionId
        ? html`<form method="POST" action="/sites/${site.id}/login-test/2fa">
            ${csrfInput(params.csrfToken)}
            <input type="hidden" name="sessionId" value="${params.loginTest2faSessionId}" />
            <div class="filter-row">
              <div class="field">
                <label for="twofa-code">2 段階認証コード</label>
                <input id="twofa-code" name="code" type="text" autocomplete="one-time-code" required />
              </div>
              <button class="btn-primary" type="submit">コードを送信</button>
            </div>
          </form>`
        : ''}`;
    }
    if (r.status === 'account_required') {
      return html`<div class="alert alert-warn">結果: <strong>account_required</strong>（アカウントを指定してください: ${r.accounts.join(', ')}）</div>`;
    }
    if (r.status === 'human_required') {
      return html`<div class="alert alert-warn">結果: <strong>human_required</strong> — ${r.message}</div>`;
    }
    return html`<div class="alert alert-error">結果: <strong>${r.status}</strong> — ${r.message}</div>`;
  };

  return layout(
    site.name,
    html`<div class="toolbar">
      <h1>
        #${site.id} ${site.name}
        <span class="badge ${site.enabled ? 'badge-ok' : 'badge-muted'}">${site.enabled ? '有効' : '無効'}</span>
      </h1>
      <div class="actions">
        <a class="btn" href="/">一覧へ戻る</a>
        <a class="btn btn-primary" href="/sites/${site.id}/edit">サイトを編集</a>
        <form class="inline-form" method="POST" action="/sites/${site.id}/toggle">
          ${csrfInput(params.csrfToken)}
          <input type="hidden" name="returnTo" value="/sites/${site.id}" />
          <button type="submit">${site.enabled ? 'サイトを無効化' : 'サイトを有効化'}</button>
        </form>
      </div>
    </div>

    <div class="card">
      <h2>基本・ログイン設定</h2>
      <dl class="dl-grid">
        <dt>ログイン URL</dt><dd><code>${site.loginUrl}</code></dd>
        <dt>許可ドメイン</dt><dd>${site.allowedDomains.join(', ')}</dd>
        <dt>利用ポリシー</dt><dd>${site.usagePolicy}</dd>
        <dt>usernameSelector</dt><dd><code>${site.loginConfig.usernameSelector}</code></dd>
        <dt>passwordSelector</dt><dd><code>${site.loginConfig.passwordSelector}</code></dd>
        <dt>submitSelector</dt><dd><code>${site.loginConfig.submitSelector}</code></dd>
        <dt>successSelector</dt><dd>${site.loginConfig.successSelector ? html`<code>${site.loginConfig.successSelector}</code>` : '-'}</dd>
        <dt>successUrlPattern</dt><dd>${site.loginConfig.successUrlPattern ? html`<code>${site.loginConfig.successUrlPattern}</code>` : '-'}</dd>
        <dt>twoFactorSelector</dt><dd>${site.loginConfig.twoFactorSelector ? html`<code>${site.loginConfig.twoFactorSelector}</code>` : '-'}</dd>
      </dl>
    </div>

    <div class="card">
      <h2>ログインテスト</h2>
      ${renderLoginTestOutcome()}
      <form method="POST" action="/sites/${site.id}/login-test">
        ${csrfInput(params.csrfToken)}
        <div class="filter-row">
          <div class="field">
            <label for="test-label">アカウントラベル（任意）</label>
            <select id="test-label" name="label">
              <option value="">自動選択</option>
              ${params.credentials
                .filter((c) => c.enabled)
                .map((c) => html`<option value="${c.label}">${c.label}</option>`)}
            </select>
          </div>
          <label class="checkbox-label">
            <input type="checkbox" name="headful" value="1" />
            ブラウザを表示モード（headful）で開く
          </label>
          <button class="btn-primary" type="submit">ログインテストを実行</button>
        </div>
      </form>
    </div>

    <div class="card">
      <div class="toolbar">
        <h2>認証情報</h2>
        <a class="btn btn-primary btn-sm" href="/sites/${site.id}/credentials/new">認証情報を追加 / 更新</a>
      </div>
      ${params.credentials.length === 0
        ? html`<p class="muted">認証情報は登録されていません。</p>`
        : html`<table>
            <thead>
              <tr>
                <th>ID</th>
                <th>ラベル</th>
                <th>ユーザー ID</th>
                <th>TOTP</th>
                <th>状態</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${params.credentials.map(
                (c) => html`<tr class="${c.enabled ? '' : 'disabled-row'}">
                  <td>${c.id}</td>
                  <td>${c.label}</td>
                  <td>${c.username}</td>
                  <td>${c.hasTotp ? 'あり' : 'なし'}</td>
                  <td>
                    <span class="badge ${c.enabled ? 'badge-ok' : 'badge-muted'}">${c.enabled ? '有効' : '無効'}</span>
                  </td>
                  <td class="actions">
                    <a class="btn btn-sm" href="/sites/${site.id}/credentials/new?label=${encodeURIComponent(c.label)}">更新</a>
                    <form class="inline-form" method="POST" action="/sites/${site.id}/credentials/${c.id}/toggle">
                      ${csrfInput(params.csrfToken)}
                      <button class="btn-sm" type="submit">${c.enabled ? '無効化' : '有効化'}</button>
                    </form>
                  </td>
                </tr>`,
              )}
            </tbody>
          </table>`}
    </div>

    <div class="card">
      <h2>別名（エイリアス）</h2>
      ${params.aliasError ? html`<div class="alert alert-error">${params.aliasError}</div>` : ''}
      ${params.aliasConflicts && params.aliasConflicts.length > 0
        ? html`<div class="alert alert-warn">
            <strong>他サイトと衝突しています:</strong>
            <ul>
              ${params.aliasConflicts.map(
                (c) =>
                  html`<li>サイト「${c.siteName}」(ID: ${c.siteId}) の${c.matchedBy === 'name' ? '正式名称' : `別名「${c.matchedValue}」`}</li>`,
              )}
            </ul>
          </div>`
        : ''}
      <form method="POST" action="/sites/${site.id}/aliases">
        ${csrfInput(params.csrfToken)}
        <div class="filter-row">
          <div class="field">
            <label for="alias-input">別名を追加</label>
            <input id="alias-input" name="alias" type="text" value="${params.aliasInput ?? ''}" required />
          </div>
          ${params.aliasConflicts && params.aliasConflicts.length > 0
            ? html`<label class="checkbox-label">
                <input type="checkbox" name="force" value="1" />
                それでも追加
              </label>`
            : ''}
          <button class="btn-primary" type="submit">追加</button>
        </div>
      </form>
      ${params.aliases.length === 0
        ? html`<p class="muted">別名は登録されていません。</p>`
        : html`<table>
            <thead>
              <tr>
                <th>別名</th>
                <th>正規化後</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${params.aliases.map(
                (a) => html`<tr>
                  <td>${a.alias}</td>
                  <td><code>${a.aliasNormalized}</code></td>
                  <td>
                    <form class="inline-form" method="POST" action="/sites/${site.id}/aliases/remove">
                      ${csrfInput(params.csrfToken)}
                      <input type="hidden" name="alias" value="${a.alias}" />
                      <button class="btn-sm btn-danger" type="submit">削除</button>
                    </form>
                  </td>
                </tr>`,
              )}
            </tbody>
          </table>`}
    </div>

    <div class="card">
      <h2>2 段階認証の設定</h2>
      ${params.twoFactorError ? html`<div class="alert alert-error">${params.twoFactorError}</div>` : ''}
      <form method="POST" action="/sites/${site.id}/twofactor">
        ${csrfInput(params.csrfToken)}
        <div class="form-grid">
          <div class="field">
            <label for="twoFactorType">方式</label>
            <select id="twoFactorType" name="twoFactorType">
              ${TWO_FACTOR_TYPES.map(
                (t) =>
                  html`<option value="${t}" ${tfValues.twoFactorType === t ? 'selected' : ''}>${t}</option>`,
              )}
            </select>
          </div>
          <div class="field">
            <label for="codeTtlSeconds">コード有効期限（秒）</label>
            <input id="codeTtlSeconds" name="codeTtlSeconds" type="number" min="1" value="${tfValues.codeTtlSeconds}" />
          </div>
          <div class="field">
            <label for="codeInputSelector">コード入力欄セレクタ</label>
            <input id="codeInputSelector" name="codeInputSelector" type="text" value="${tfValues.codeInputSelector}" />
          </div>
          <div class="field">
            <label for="codeSubmitSelector">コード送信ボタンセレクタ</label>
            <input id="codeSubmitSelector" name="codeSubmitSelector" type="text" value="${tfValues.codeSubmitSelector}" />
          </div>
          <div class="field">
            <label for="mailAccount">メールアカウント</label>
            <select id="mailAccount" name="mailAccount">
              <option value="">（未指定 / 変更しない）</option>
              ${params.mailAccounts.map(
                (m) =>
                  html`<option value="${m.name}" ${tfValues.mailAccount === m.name ? 'selected' : ''}>${m.name} (${m.provider})</option>`,
              )}
            </select>
          </div>
          <div class="field">
            <label for="mailSender">送信元メールアドレス</label>
            <input id="mailSender" name="mailSender" type="text" value="${tfValues.mailSender}" />
          </div>
          <div class="field">
            <label for="mailSubjectPattern">件名に含まれる文字列（大文字小文字無視）</label>
            <input id="mailSubjectPattern" name="mailSubjectPattern" type="text" value="${tfValues.mailSubjectPattern}" />
          </div>
          <div class="field">
            <label for="codeRegex">コード抽出正規表現</label>
            <input id="codeRegex" name="codeRegex" type="text" value="${tfValues.codeRegex}" />
          </div>
          <div class="field">
            <label class="checkbox-label">
              <input type="checkbox" name="rememberDevice" value="1" ${tfValues.rememberDevice ? 'checked' : ''} />
              デバイスを記憶する（rememberDevice）
            </label>
          </div>
          <div class="field">
            <label for="rememberDeviceSelector">デバイス記憶チェックボックスセレクタ</label>
            <input id="rememberDeviceSelector" name="rememberDeviceSelector" type="text" value="${tfValues.rememberDeviceSelector}" />
          </div>
        </div>
        <button class="btn-primary" type="submit">2 段階認証設定を保存</button>
      </form>
    </div>`,
  );
}

export function renderCredentialFormPage(params: {
  site: Site;
  labelValue: string;
  usernameValue: string;
  error?: string;
  csrfToken: string;
}): string {
  // パスワードと TOTP シードは常に空で描画し、画面に一度も表示しない
  return layout(
    `認証情報の登録・更新 (${params.site.name})`,
    html`<div class="toolbar">
      <h1>認証情報の登録・更新: ${params.site.name}</h1>
      <a class="btn" href="/sites/${params.site.id}">サイト詳細へ戻る</a>
    </div>
    <div class="card">
      ${params.error ? html`<div class="alert alert-error">${params.error}</div>` : ''}
      <form method="POST" action="/sites/${params.site.id}/credentials/new">
        ${csrfInput(params.csrfToken)}
        <div class="form-grid">
          <div class="field">
            <label for="label">ラベル</label>
            <input id="label" name="label" type="text" value="${params.labelValue}" required />
            <div class="help">同じラベルが存在する場合は上書き更新されます（既定: default）</div>
          </div>
          <div class="field">
            <label for="username">ユーザー ID（必須）</label>
            <input id="username" name="username" type="text" value="${params.usernameValue}" autocomplete="username" required />
          </div>
          <div class="field">
            <label for="password">パスワード（必須）</label>
            <input id="password" name="password" type="password" value="" autocomplete="new-password" required />
          </div>
          <div class="field">
            <label for="passwordConfirm">パスワード（確認用・必須）</label>
            <input id="passwordConfirm" name="passwordConfirm" type="password" value="" autocomplete="new-password" required />
          </div>
          <div class="field">
            <label for="totpSecret">TOTP シード（任意）</label>
            <input id="totpSecret" name="totpSecret" type="password" value="" autocomplete="off" />
            <div class="help">Base32 文字列または otpauth://totp/... URI。更新時に空欄なら既存の TOTP シードを維持します。</div>
          </div>
        </div>
        <div class="actions">
          <button class="btn-primary" type="submit">保存する</button>
          <a class="btn" href="/sites/${params.site.id}">キャンセル</a>
        </div>
      </form>
    </div>`,
  );
}

export function renderMailPage(params: {
  accounts: readonly MailAccountSummary[];
  error?: string;
  csrfToken: string;
}): string {
  return layout(
    'メールアカウント',
    html`<h1>メールアカウント</h1>
    <div class="card">
      <p>メールアカウント（Gmail OAuth）の追加は管理 CLI から行ってください。</p>
      <p><code>pass-pass mail add-gmail &lt;名前&gt; --client-id &lt;クライアントID&gt;</code></p>
    </div>
    <div class="card">
      <h2>登録済みアカウント</h2>
      ${params.error ? html`<div class="alert alert-error">${params.error}</div>` : ''}
      ${params.accounts.length === 0
        ? html`<p class="muted">メールアカウントは登録されていません。</p>`
        : html`<table>
            <thead>
              <tr>
                <th>名前</th>
                <th>プロバイダ</th>
                <th>登録日時</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${params.accounts.map(
                (acc) => html`<tr>
                  <td>${acc.name}</td>
                  <td>${acc.provider}</td>
                  <td>${acc.createdAt}</td>
                  <td>
                    <form class="inline-form" method="POST" action="/mail/remove">
                      ${csrfInput(params.csrfToken)}
                      <input type="hidden" name="name" value="${acc.name}" />
                      <button class="btn-sm btn-danger" type="submit">削除</button>
                    </form>
                  </td>
                </tr>`,
              )}
            </tbody>
          </table>`}
    </div>`,
  );
}

export interface AuditFilterState {
  actor: string;
  action: string;
  siteId: string;
}

export function renderAuditPage(params: {
  entries: readonly AuditLogEntry[];
  sites: readonly Site[];
  filter: AuditFilterState;
}): string {
  const siteNames = new Map<number, string>(params.sites.map((s) => [s.id, s.name]));

  return layout(
    '監査ログ',
    html`<h1>監査ログ（最新 100 件）</h1>
    <div class="card">
      <form method="GET" action="/audit">
        <div class="filter-row">
          <div class="field">
            <label for="actor">Actor</label>
            <select id="actor" name="actor">
              <option value="" ${params.filter.actor === '' ? 'selected' : ''}>すべて</option>
              <option value="ai" ${params.filter.actor === 'ai' ? 'selected' : ''}>ai</option>
              <option value="admin" ${params.filter.actor === 'admin' ? 'selected' : ''}>admin</option>
            </select>
          </div>
          <div class="field">
            <label for="action">Action</label>
            <input id="action" name="action" type="text" value="${params.filter.action}" placeholder="例: login, site.add" />
          </div>
          <div class="field">
            <label for="site_id">サイト</label>
            <select id="site_id" name="site_id">
              <option value="" ${params.filter.siteId === '' ? 'selected' : ''}>すべて</option>
              ${params.sites.map(
                (s) =>
                  html`<option value="${s.id}" ${params.filter.siteId === String(s.id) ? 'selected' : ''}>#${s.id} ${s.name}</option>`,
              )}
            </select>
          </div>
          <button class="btn-primary" type="submit">絞り込む</button>
          <a class="btn" href="/audit">リセット</a>
        </div>
      </form>
    </div>
    <div class="card">
      ${params.entries.length === 0
        ? html`<p class="muted">該当する監査ログはありません。</p>`
        : html`<table>
            <thead>
              <tr>
                <th>ID</th>
                <th>日時 (UTC)</th>
                <th>Actor</th>
                <th>Action</th>
                <th>サイト</th>
                <th>結果</th>
                <th>詳細</th>
              </tr>
            </thead>
            <tbody>
              ${params.entries.map(
                (e) => html`<tr>
                  <td>${e.id}</td>
                  <td><code>${e.at}</code></td>
                  <td>${e.actor}</td>
                  <td><code>${e.action}</code></td>
                  <td>${e.siteId === null ? '-' : `#${e.siteId} ${siteNames.get(e.siteId) ?? ''}`}</td>
                  <td>${e.result}</td>
                  <td>${e.detail ?? '-'}</td>
                </tr>`,
              )}
            </tbody>
          </table>`}
    </div>`,
  );
}
