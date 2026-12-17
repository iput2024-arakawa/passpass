# pass-pass

AI にパスワードを見せずに、登録済みの Web サイトへログインして情報を取得させるためのローカルツール（管理 CLI + MCP サーバー）です。

## 仕組み

- パスワード・TOTP シード・セッション（Cookie 等）・メール OAuth トークンは、macOS キーチェーンの暗号鍵（AES-256-GCM）で暗号化してローカルの SQLite DB（`~/.pass-pass/pass-pass.db`）に保存します。
- サイトや認証情報の登録・変更は人だけが管理 CLI から行います（MCP ツールには登録・変更機能を含めません）。
- AI がログインを要求すると、MCP サーバー自身が Playwright のブラウザでログインを実行し、許可ドメイン配下のページ本文（秘密情報を自動マスク済み）だけを AI に返します。

## セットアップ（macOS / Node.js 26 以上）

```bash
npm install
npx playwright install chromium
npm run build
./dist/cli/index.js init
```

グローバルコマンドとして使いたい場合は `npm link` を実行すると `pass-pass` として呼び出せます（以降は `pass-pass` と表記します）。

環境点検を行うには次を実行します。

```bash
pass-pass doctor
```

## サイト登録の例

```bash
# 1. サイトを登録（作成された siteId が表示されます。例: 1）
pass-pass site add \
  --name "Example 銀行" \
  --login-url "https://login.example.com/signin" \
  --allowed-domain "example.com" \
  --username-selector "#username" \
  --password-selector "#password" \
  --submit-selector "button[type=submit]" \
  --success-selector ".dashboard" \
  --policy normal

# 2. 検索しやすい別名を登録
pass-pass alias add 1 "エグザンプル"

# 3. 認証情報を登録（パスワードは対話入力・エコーなし）
pass-pass credential set 1 --username "alice@example.com"

# 4. 2 段階認証の設定（必要な場合）
pass-pass twofactor set 1 --type totp \
  --code-input-selector "#otp" \
  --code-submit-selector "#verify"

# 5. ログインテスト
pass-pass login-test 1
```

## 2 段階認証の設定例

### 1. TOTP（認証アプリ）

シードを登録しておくと、MCP サーバーがコードを生成して自動入力します（AI は関与しません）。シードは Base32 文字列または `otpauth://totp/...` URI に対応しています。

```bash
pass-pass credential set 1 --username "alice@example.com" --totp
pass-pass twofactor set 1 --type totp \
  --code-input-selector "#otp" \
  --code-submit-selector "#verify"
```

### 2. メールコード（サーバー自動取得: `email_code_server`）

事前に Google Cloud Console で Gmail API 用の OAuth クライアントを作成します。

1. Google Cloud Console でプロジェクトを作成し、**Gmail API** を有効化する。
2. **OAuth 同意画面**を設定し、テストユーザーに自分の Google アカウントを追加する。
3. **認証情報 → OAuth クライアント ID を作成** で、アプリケーションの種類に **デスクトップ アプリ** を選択し、クライアント ID とクライアントシークレットを控える。

次に管理 CLI で Gmail アカウントを登録します（読み取り専用スコープ `gmail.readonly` のみ使用）。

```bash
pass-pass mail add-gmail personal --client-id "<クライアントID>"
# プロンプトで Client secret を入力するとブラウザが開きます

pass-pass twofactor set 1 --type email_code_server \
  --code-input-selector "#otp" \
  --code-submit-selector "#verify" \
  --mail-account personal \
  --mail-sender "no-reply@example.com" \
  --mail-subject "認証コード" \
  --code-regex "\b(\d{6})\b"
```

### 3. メールコード（AI 側メール連携: `email_code_ai`）

AI 側が既にメール検索手段を持っている場合は、送信元や件名の手がかり（`hint`）を AI に返します。

```bash
pass-pass twofactor set 1 --type email_code_ai \
  --code-input-selector "#otp" \
  --code-submit-selector "#verify" \
  --mail-sender "no-reply@example.com" \
  --mail-subject "認証コード"
```

### 4. SMS コード（`sms_code`）

AI がユーザーに SMS コードを尋ね、`submit_2fa_code` で送信します。

```bash
pass-pass twofactor set 1 --type sms_code \
  --code-input-selector "#sms-code" \
  --code-submit-selector "#verify"
```

### 5. プッシュ通知・手動操作（`push` / `manual`）

管理者が表示モードで認証を完了するとセッション（`storageState`）が暗号化保存され、以降の AI ログインで再利用できます。

```bash
pass-pass login-test 1 --headful
```

## ローカル管理画面（Web UI）

管理 CLI と同じ登録・編集・ログインテスト・監査ログ閲覧をローカルブラウザから行えます。

```bash
pass-pass web          # 既定ポート 4780（127.0.0.1 のみ）
pass-pass web --port 5000
```

起動すると使い捨ての認証トークン付き URL（`http://127.0.0.1:4780/auth?token=...`）が表示され、ブラウザが自動で開きます。終了は `Ctrl+C` です。

## Claude Code への登録方法

`npm run build` 実行後、絶対パスを指定して MCP サーバーを登録します。

```bash
claude mcp add pass-pass -- node /絶対パス/pass-pass/dist/mcp/server.js
```

## セキュリティ上の注意

- **パスワード・TOTP シード・クライアントシークレットはコマンドライン引数で渡せません**。対話入力（TTY・非表示）または `--password-stdin` を使用してください。
- **DB とキーチェーンの保護**: データディレクトリは `0700`、DB ファイルは `0600` で作成されます。暗号鍵は macOS キーチェーン（service: `pass-pass`, account: `master-key`）に保存され、`pass-pass rotate-key` で安全に入れ替えできます。**`rotate-key` を実行する前は、必ず MCP サーバー（Claude Code など）と `pass-pass web` を停止してください。** 環境変数 `PASS_PASS_MASTER_KEY` は開発・テスト用途のみに使用してください。
- **許可ドメイン制限**: ログイン時の入力・送信および `fetch_page` は登録済みの `allowed_domains` 配下の HTTPS URL のみに限定され、許可外ドメインへのメインフレーム遷移や POST 送信はブラウザ層で遮断されます。
- **`DEBUG=pw:` / `PWDEBUG` の禁止**: Playwright のデバッグログは入力値（パスワード等）を出力するおそれがあるため、`DEBUG` に `pw:` が含まれる場合や `PWDEBUG` が設定されている場合は MCP サーバーおよび `login-test` の起動を拒否します。
- **利用規約の確認**: 自動ログインやスクレイピングを禁止しているサイトには登録しないでください。重要なサイトには `--policy confirm`（実行前に確認）や `--policy disabled` を活用してください。

## コマンド一覧

| コマンド | 説明 |
|---|---|
| `pass-pass init` | キーチェーンの暗号鍵と DB を初期化 |
| `pass-pass site add / list / show / update / enable / disable` | サイトの登録・一覧・詳細・更新・有効化/無効化 |
| `pass-pass alias add / remove / list` | サイト別名の管理（他サイト衝突検出付き） |
| `pass-pass credential set / list / enable / disable` | 認証情報の管理（一覧にパスワードは表示しない） |
| `pass-pass twofactor set / show` | 2 段階認証フローの設定・確認 |
| `pass-pass mail add-gmail / list / remove` | 2FA 用 Gmail アカウントの OAuth 登録・管理 |
| `pass-pass resolve <query> [--json]` | 名前解決の結果確認 |
| `pass-pass login-test <siteId> [--label <l>] [--headful]` | ログイン動作テストおよび手動 2FA 完了 |
| `pass-pass audit list [--limit <n>] [--json]` | 監査ログの表示 |
| `pass-pass rotate-key [--yes]` | キーチェーン暗号鍵の入れ替えと全 DB 再暗号化（実行前に MCP / `pass-pass web` を停止） |
| `pass-pass doctor [--fix]` | 権限・鍵・DB・復号・Playwright の点検（`--fix` で権限修正） |
| `pass-pass web [--port <n>]` | ローカル管理画面を `127.0.0.1` で起動（既定ポート 4780） |

## CI

GitHub Actions（`.github/workflows/ci.yml`）により、すべてのブランチへの `push` および手動実行（`workflow_dispatch`）時に `ubuntu-latest` / Node.js 26 上で型チェック（`npm run typecheck`）、ビルド（`npm run build`）、Playwright Chromium のテスト（`npm test`）が自動実行されます。テストはすべて一時ディレクトリ上の DB・テスト用の暗号鍵・モックした偽サイトのみを使用するため、GitHub Actions の Secrets 登録は不要です。
