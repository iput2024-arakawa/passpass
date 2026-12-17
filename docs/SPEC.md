# pass-pass 実装仕様

設計書: https://claude.ai/artifact/4xqAwKuS96gde2sYk93wRJ （この仕様はその実装向けの要約）

AI がパスワードを見ずに、登録済みサイトへログインして情報を取得できるようにする。
MCP サーバー自身がブラウザ（Playwright）でログインし、ページ内容だけを AI に返す。
登録・変更は人が管理 CLI（後に管理 Web 画面）から行い、AI のツールには含めない。

## 前提

- 利用者は 1 人、ローカルの macOS 1 台で動かす。
- Node.js 26（ESM）、TypeScript（strict）。
- DB は組み込みの `node:sqlite`（`DatabaseSync`）。ネイティブモジュールは使わない。
- テストは vitest。実行は tsx。
- 依存: `@modelcontextprotocol/sdk`、`playwright`、`zod`、`commander`、`otpauth`（TOTP、後の工程）。

## ディレクトリ

```
src/
  core/
    paths.ts        データディレクトリ（既定 ~/.pass-pass、環境変数 PASS_PASS_HOME で上書き）
    keyProvider.ts  暗号鍵の取得（キーチェーン / 環境変数）
    crypto.ts       AES-256-GCM の暗号化・復号
    db.ts           DB を開く・スキーマ作成・マイグレーション
    normalize.ts    名前の正規化
    resolve.ts      名前解決
    repo/           テーブルごとの操作（sites, aliases, credentials, authFlows, sessionStates, audit）
    index.ts        共通ライブラリの入口（CLI・MCP・Web はここだけを使う）
  cli/index.ts      管理 CLI
  mcp/server.ts     MCP サーバー（stdio）
  browser/          Playwright によるログインとセッション管理
  twofactor/        2 段階認証ハンドラ
tests/              vitest
```

## データディレクトリ

- 既定 `~/.pass-pass/`。ディレクトリは 0700、DB ファイル `pass-pass.db` は 0600 で作る。
- `PASS_PASS_HOME` で場所を変えられる（テストで使う）。

## 暗号化

- AES-256-GCM。IV は毎回ランダム 12 バイト。
- 保存形式（BLOB）: `0x01`（形式バージョン 1 バイト）| IV 12 バイト | 認証タグ 16 バイト | 暗号文。
- AAD に用途を入れる: `pass-pass:v1:<purpose>`。purpose は `password` / `totp` / `storage_state`。用途の違う暗号文の入れ替えを防ぐ。
- 復号に失敗したら例外を投げる。例外メッセージに平文・鍵・暗号文を含めない。

## 暗号鍵（KeyProvider）

```ts
interface KeyProvider { getKey(): Promise<Buffer> }   // 32 バイト
```

- `KeychainKeyProvider`: macOS キーチェーンの汎用パスワード（service `pass-pass`, account `master-key`、値は base64）。
  - 取得: `security find-generic-password -s pass-pass -a master-key -w`
  - 作成（`init` のときだけ）: 32 バイトを `crypto.randomBytes` で作り `security add-generic-password -s pass-pass -a master-key -w <base64>`。既にあれば上書きしない。
  - `child_process.execFile` を使う。シェル経由（`exec`、文字列連結）は禁止。
- `EnvKeyProvider`: 環境変数 `PASS_PASS_MASTER_KEY`（base64、32 バイト）。開発・テスト用。
- `createKeyProvider()`: `PASS_PASS_MASTER_KEY` があれば Env、なければ Keychain。
- 鍵はメモリにキャッシュしてよい。ログや例外に出さない。

## スキーマ

`PRAGMA user_version` でスキーマのバージョンを管理する。`PRAGMA foreign_keys = ON`。日時は ISO 8601 文字列（UTC）。

```sql
CREATE TABLE sites (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,                 -- 正式名称
  name_normalized TEXT NOT NULL,
  login_url TEXT NOT NULL,
  allowed_domains TEXT NOT NULL,             -- JSON 配列。例 ["example.com","login.example.com"]
  login_config TEXT NOT NULL,                -- JSON。下記 LoginConfig
  usage_policy TEXT NOT NULL DEFAULT 'normal'
    CHECK (usage_policy IN ('normal','read_only','confirm','disabled')),
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE site_aliases (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  alias TEXT NOT NULL,
  alias_normalized TEXT NOT NULL,
  UNIQUE (site_id, alias_normalized)
);

CREATE TABLE credentials (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  label TEXT NOT NULL DEFAULT 'default',
  username TEXT NOT NULL,
  password_enc BLOB NOT NULL,
  totp_secret_enc BLOB,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (site_id, label)
);

CREATE TABLE site_auth_flows (
  site_id INTEGER PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
  two_factor_type TEXT NOT NULL DEFAULT 'none'
    CHECK (two_factor_type IN ('none','email_code_ai','email_code_server','totp','sms_code','push','manual')),
  code_input_selector TEXT,
  code_submit_selector TEXT,
  mail_account TEXT,
  mail_sender TEXT,
  mail_subject_pattern TEXT,
  code_regex TEXT,
  code_ttl_seconds INTEGER NOT NULL DEFAULT 300,
  remember_device INTEGER NOT NULL DEFAULT 0,
  remember_device_selector TEXT
);

CREATE TABLE session_states (
  credential_id INTEGER PRIMARY KEY REFERENCES credentials(id) ON DELETE CASCADE,
  storage_state_enc BLOB NOT NULL,           -- Playwright の storageState を暗号化
  updated_at TEXT NOT NULL
);

CREATE TABLE audit_logs (
  id INTEGER PRIMARY KEY,
  at TEXT NOT NULL,
  actor TEXT NOT NULL CHECK (actor IN ('ai','admin')),
  action TEXT NOT NULL,
  site_id INTEGER,
  result TEXT NOT NULL,                      -- 'ok' / 'error' / 'denied' など
  detail TEXT                                -- パスワード・コード・Cookie は絶対に入れない
);
```

```ts
type LoginConfig = {
  usernameSelector: string;
  passwordSelector: string;
  submitSelector: string;
  successSelector?: string;      // ログイン成功時に現れる要素
  successUrlPattern?: string;    // ログイン成功後の URL に一致する正規表現
  twoFactorSelector?: string;    // 2 段階認証の入力画面に現れる要素
};
```

削除は物理削除ではなく `enabled = 0`（無効化）を基本にする。

## 名前の正規化（normalize.ts）

1. `String.prototype.normalize('NFKC')`
2. 小文字化
3. ひらがなをカタカナに変換
4. 空白・句読点・記号（`/[\s\p{P}\p{S}]/gu`）を除去

## 名前解決（resolve.ts）

`resolveSite(query)` → `{ status: 'single' | 'multiple' | 'none', candidates: Candidate[], suggestions: Candidate[] }`

- `Candidate = { siteId, name, aliases: string[], loginUrl }`
- 対象は `enabled = 1` のサイトだけ。
- 1. 完全一致: 正規化した query が、正式名称か別名の正規化値と等しいサイト。
- 2. 1 が 0 件なら部分一致: どちらかがもう一方を含むサイト（正規化値で比較）。
- 3. 1・2 で見つかったサイトの数で status を決める（同じサイトは 1 件と数える）。
- 4. 0 件なら `suggestions` に、正規化値の編集距離から求めた類似度（1 − 距離 / 長い方の長さ）が 0.5 以上のサイトを、高い順に最大 5 件入れる。

## 監査ログ

- `audit.log({ actor, action, siteId?, result, detail? })`
- detail に秘密情報を入れない。呼び出し側の責任に加え、`detail` に `password` / `code` / `cookie` などの値が入らない設計にする（文字列で渡すのは状況説明だけ）。

## 2 段階認証

| 方式 | 動き |
|---|---|
| totp | 認証情報に TOTP シードがあれば、サーバーがコードを生成して自動入力する（AI は関与しない）。シードがなければ human_required |
| email_code_ai | 2fa_required を返す。AI が自分のメール連携でコードを探し、submit_2fa_code で渡す |
| email_code_server | 2fa_required を返す。AI が fetch_2fa_code を呼ぶと、サーバーがメールを検索してコードだけを返す。AI が submit_2fa_code で渡す |
| sms_code | 2fa_required を返す。AI がユーザーにコードを尋ねる |
| none / push / manual | human_required |

### メールアカウント（スキーマ v2）

```sql
CREATE TABLE mail_accounts (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,                 -- site_auth_flows.mail_account が参照する名前
  provider TEXT NOT NULL CHECK (provider IN ('gmail')),
  client_id TEXT NOT NULL,
  client_secret_enc BLOB NOT NULL,           -- purpose 'mail_oauth'
  refresh_token_enc BLOB NOT NULL,           -- purpose 'mail_oauth'
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
```

- Gmail API は読み取り専用スコープ `https://www.googleapis.com/auth/gmail.readonly` だけを使う。
- 暗号化の purpose に `mail_oauth` を追加する。

## MCP ツール（後の工程）

| ツール | 引数 | 返り値 |
|---|---|---|
| resolve_site | query | resolveSite の結果 |
| list_sites | なし | 名称と別名の一覧 |
| login | site_id, account? | status（logged_in / 2fa_required / human_required / failed）, session_id, 2 段階認証の手がかり |
| submit_2fa_code | session_id, code | status |
| fetch_2fa_code | session_id | コードのみ（email_code_server のとき） |
| fetch_page | session_id, url | ページのテキスト（許可ドメインのみ、秘密情報をマスク） |
| close_session | session_id | status |

どのツールもパスワードを返さない。登録・変更のツールは作らない。
