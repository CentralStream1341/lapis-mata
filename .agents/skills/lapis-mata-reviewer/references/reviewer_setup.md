# 敵対的レビュアー（プル型）セットアップ・`/schedule` 運用ガイド

本手順書は、`LAPIS_MATA_ROLE` によるツールロール分離と、Antigravity `/schedule` を使った自動ポーリングレビューの構成方法をまとめる。全体背景や GitHub Actions との使い分けは [execution_notes.md](execution_notes.md) を参照。

## 1. GitHub App 認証情報の配置（ホスト側 `chmod 600`）

`~/.config/lapis-mata/github-app.json`（または `LAPIS_MATA_CREDENTIALS_DIR`）に最小限の設定を配置する。

```json
{
  "app_id": "123456",
  "installation_id": "78901234",
  "private_key_path": "private-key.pem",
  "allowed_repositories": [
    "CentralStream1341/lapis-mata"
  ]
}
```

- 複数リポジトリを横断レビューする場合は `allowed_repositories` に `"owner/repo"` を列挙する（ワイルドカード禁止）。
- `github-app.json` と `private-key.pem` はリポジトリ外に配置し、ホスト側で `chmod 600` を付与する。
- `bot_login` を省略しても `GET /app` から `<app-slug>[bot]` が自動確定される（`bot_login` を明記した場合は一致検証が行われる）。

## 2. MCP サーバーのロール分離設定（`LAPIS_MATA_ROLE`）

開発用セッションとレビュー用セッションでツール露出を物理分離するため、**同一の有効 `mcp_config.json` に `lapis-mata-dev` と `lapis-mata-reviewer` を併記せず**、別プロファイル／別 `mcp_config.json`（またはセッション単位のサーバー有効化切替）で片方のみを有効化する。

- `uv run poe mcp-config` 等で生成された既定の `lapis-mata` エントリ（`LAPIS_MATA_ROLE` 未設定時は `role=all` 相当）が残っていると全ツールが露出するため、本番運用時は既定エントリを必ず無効化・削除すること。

### 開発用プロファイル（実装エージェント向け）

```json
{
  "mcpServers": {
    "lapis-mata-dev": {
      "command": "/opt/lapis-mata/.venv/bin/lapis-mata",
      "env": {
        "LAPIS_MATA_ROLE": "dev"
      }
    }
  }
}
```

- 公開ツール: `ping`, `inspect_workspace`, `submit_for_review`, `validate_decision_table`（`post_review_result` は登録されない）

### レビュー用プロファイル（敵対的レビュアー向け）

```json
{
  "mcpServers": {
    "lapis-mata-reviewer": {
      "command": "/opt/lapis-mata/.venv/bin/lapis-mata",
      "env": {
        "LAPIS_MATA_ROLE": "reviewer"
      }
    }
  }
}
```

- 公開ツール: `ping`, `fetch_pending_review`, `post_review_result`（ファイル変更系・`submit_for_review` 等は登録されない）
- 不正な `LAPIS_MATA_ROLE` 値を指定した場合は起動時に終了コード `2` で停止し、`stdout`（JSON-RPC チャネル）を汚染しない。

## 3. `/schedule` 定期ポーリング設定

Antigravity の `/schedule` で、独立した新規会話として定期ポーリングジョブを登録する（例: 10〜15 分間隔）。

### 推奨プロンプト例

```text
lapis-mata-reviewer Skill（.agents/skills/lapis-mata-reviewer/SKILL.md）の手順に従い、
LAPIS_MATA_ROLE=reviewer のツール（ping / fetch_pending_review / post_review_result）のみを使用して
未レビュー PR を確認してください。
1 回の実行でレビュー対象とするのは先頭 1 件のみとし、ファイル編集やシェルコマンドは絶対に実行しないでください。
`Status: EMPTY` または `Status: SKIPPED` の場合は何も投稿せず結果を簡潔に報告して終了してください。
```

### 運用のポイント
- `Remaining queue` に複数 PR がある場合でも、1 トリガーあたり 1 PR だけ処理してコンテキストを独立に保つ。
- 投稿仕様・厳格 JSON 形式は [review_output_schema.md](review_output_schema.md) を参照する。
