export const STYLE_CSS = `
:root {
  --bg: #f6f7f9;
  --card: #ffffff;
  --border: #d8dee6;
  --text: #1c2430;
  --muted: #5b6778;
  --primary: #1d4ed8;
  --primary-hover: #1e40af;
  --danger: #b91c1c;
  --danger-bg: #fef2f2;
  --warn: #92400e;
  --warn-bg: #fffbeb;
  --ok: #166534;
  --ok-bg: #f0fdf4;
}

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Hiragino Sans", "Yu Gothic", sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}

header {
  background: var(--card);
  border-bottom: 1px solid var(--border);
  padding: 12px 24px;
  display: flex;
  align-items: center;
  gap: 24px;
}

header .brand {
  font-weight: 700;
  font-size: 1.1rem;
  color: var(--text);
  text-decoration: none;
}

header nav {
  display: flex;
  gap: 16px;
}

header nav a {
  color: var(--primary);
  text-decoration: none;
  font-size: 0.95rem;
}

header nav a:hover {
  text-decoration: underline;
}

main {
  max-width: 1080px;
  margin: 24px auto;
  padding: 0 20px 48px;
}

h1 {
  font-size: 1.4rem;
  margin: 0 0 16px;
}

h2 {
  font-size: 1.1rem;
  margin: 0 0 12px;
}

.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 18px 20px;
  margin-bottom: 18px;
}

.toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 16px;
}

.actions {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.inline-form {
  display: inline-block;
  margin: 0;
}

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.92rem;
}

th, td {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}

th {
  color: var(--muted);
  font-weight: 600;
  white-space: nowrap;
}

tr.disabled-row {
  opacity: 0.65;
}

.btn, button {
  display: inline-block;
  padding: 6px 12px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--card);
  color: var(--text);
  font-size: 0.9rem;
  text-decoration: none;
  cursor: pointer;
}

.btn-primary, button.btn-primary {
  background: var(--primary);
  border-color: var(--primary);
  color: #ffffff;
}

.btn-primary:hover, button.btn-primary:hover {
  background: var(--primary-hover);
}

.btn-danger, button.btn-danger {
  border-color: var(--danger);
  color: var(--danger);
}

.btn-sm {
  padding: 4px 8px;
  font-size: 0.82rem;
}

.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 600;
}

.badge-ok {
  background: var(--ok-bg);
  color: var(--ok);
}

.badge-muted {
  background: #e5e7eb;
  color: #374151;
}

.alert {
  padding: 10px 14px;
  border-radius: 6px;
  margin-bottom: 14px;
  font-size: 0.92rem;
}

.alert-error {
  background: var(--danger-bg);
  border: 1px solid #fecaca;
  color: var(--danger);
}

.alert-warn {
  background: var(--warn-bg);
  border: 1px solid #fde68a;
  color: var(--warn);
}

.alert-ok {
  background: var(--ok-bg);
  border: 1px solid #bbf7d0;
  color: var(--ok);
}

.form-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 14px;
}

.field {
  margin-bottom: 12px;
}

.field label {
  display: block;
  font-weight: 600;
  font-size: 0.88rem;
  margin-bottom: 4px;
}

.field input[type="text"],
.field input[type="url"],
.field input[type="password"],
.field input[type="number"],
.field select,
.field textarea {
  width: 100%;
  padding: 7px 10px;
  border: 1px solid var(--border);
  border-radius: 6px;
  font-size: 0.92rem;
  font-family: inherit;
  background: #ffffff;
}

.field textarea {
  min-height: 84px;
  resize: vertical;
}

.field .help {
  color: var(--muted);
  font-size: 0.8rem;
  margin-top: 3px;
}

.checkbox-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 0.9rem;
  cursor: pointer;
}

.dl-grid {
  display: grid;
  grid-template-columns: 180px 1fr;
  gap: 6px 14px;
  margin: 0;
  font-size: 0.92rem;
}

.dl-grid dt {
  color: var(--muted);
  font-weight: 600;
}

.dl-grid dd {
  margin: 0;
  word-break: break-all;
}

.filter-row {
  display: flex;
  gap: 12px;
  flex-wrap: wrap;
  align-items: flex-end;
  margin-bottom: 14px;
}

.filter-row .field {
  margin-bottom: 0;
  min-width: 160px;
}

code {
  background: #eef2f6;
  padding: 1px 5px;
  border-radius: 4px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 0.86rem;
}

.muted {
  color: var(--muted);
}
`;
