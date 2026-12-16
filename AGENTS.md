# LapisMata 開発規約

## 現在のフェーズとスコープ
- 現在のフェーズ: **Phase 4（Rubedo — 万能触媒の完成 / 監督の自動化・量産）**。
- スコープ内:
  - **Track A（PR 上の敵対的レビュー自動化）**: PR 自体を永続キューとするプル型レビュー基盤（`fetch_pending_review` / `post_review_result` 高レベル MCP ツール、`LAPIS_MATA_ROLE` によるツールロール分離、GitHub REST API 完結・最小権限トークン、`GET /app` による Bot ログイン自動確定、投稿直前 TOCTOU 再検証）、およびオプションの GitHub Actions 実行境界（軽量 Python スクリプト＋薄い `ReviewProvider` 境界〔第 1 号: `GeminiReviewProvider` / `GEMINI_API_KEY`〕、`.github/workflows/reusable-adversarial-review.yml`）。いずれもインジェクション耐性プロンプト、PR 監査ログ用のラウンド別レビューコメント（履歴を上書き消去せず追記し、隠しマーカー `<!-- lapis-mata-review: sha=... -->` で同一コミット SHA への重複投稿のみ防止）、最小権限・フォーク PR 遮断／シークレット非露出・差分上限・安全な縮退〔AI レビューを Branch Protection の必須チェックへ誤結合しない〕を強制する。
  - **Track B（Core の Reusable Workflows 化＋薄い Template リポジトリ連携）**: 既存 CI・チート検知の Reusable Workflow 化と、別リポジトリの薄い Template からバージョン指定で外部参照できる配線。
  - **Track C（メトリクス計測境界）**: CI 通過率・レビュー指摘件数・リトライ回数・トークン／費用の計測境界（非公開ソースコード全文や認証情報を外部テレメトリへ送信せず、計測障害時は fail-open とする）。
  - **既存基盤の維持**: `inspect_workspace` / `submit_for_review` / `validate_decision_table` MCP ツール、Non-Goals 入り GitHub Issue Forms（`.github/ISSUE_TEMPLATE/`）、および `lapis-mata-dev` Skill（`.agents/skills/`）の不変条件を維持する。
- Non-Goals（スコープ外・禁止事項）: 明示的な指示がない限り、以下の実装を禁止する:
  - 自動マージ（auto-merge）および force-push（`--force` / `--force-with-lease`）
  - `pull_request_target` の使用、およびフォーク PR への API シークレット露出
  - PR 差分やコメント由来の任意シェルコマンド実行、任意検証コマンド実行ランナー、汎用 GitHub API 読み書きラッパー
  - 既存 `lapis-mata` リポジトリ自体を Template リポジトリへ変換すること（Core として維持し、Template は薄い配線のみ別リポジトリ化する）
  - 専用ダッシュボードや独自レビュー UI の自作（PR コメント欄を唯一の監査ログ兼インターフェースとし、メトリクスは既存外部基盤へ集約する）
- `.agents/docs/` は長期ロードマップ（Phase 1〜4）を記述している。Phase 4 の各 Track は小 PR 分割で段階的に実装し、現在の PR のスコープ外にある後続 Track や未着手機能を先回り実装してはならない。
- フェーズ移行ルール: 新フェーズ用ブランチ（例: `phase/rubedo`）の最初のコミットで「現在のフェーズ」と本スコープ節を更新すること。

## 命名規則
- ブランド／ドキュメント: `LapisMata` | リポジトリ／CLI: `lapis-mata` | Python パッケージ: `lapis_mata`。

## アーキテクチャ境界
- `src/lapis_mata/server.py`: MCP I/O 境界、ツール登録、`stderr` ロギング設定のみを担当する。
- `src/lapis_mata/core/`: 純粋なドメイン／ツールロジック。`mcp` および `lapis_mata.server` を import してはならない（`import-linter` で強制）。
- `mcp` v2（`mcp.server.mcpserver.MCPServer`）を維持すること。v1 `FastMCP` へ切り替えてはならない。

## MCP ランタイム規約（`src/lapis_mata/`）
- `stdout` への出力を一切禁止する: `print()`、`sys.stdout` / `sys.__stdout__`、`os.write`、`os.fdopen`、`open(1, ...)` / `io.open(1, ...)`、`from <sensitive> import *` によるワイルドカード import、および `sys` / `os` / `subprocess` / `asyncio` / `builtins` に対する `getattr()` を禁止する。ログは `sys.stderr` へルーティングされた `logging` のみで出力すること。
- 動的コード実行（`eval()`、`exec()`、`compile()`、`__import__()`）を禁止する: 検証済みの宣言的スキーマのみを受理し、サイズ・ネスト深度・直積規模・ソルバータイムアウト・結果件数の上限を強制し、ワークスペース外・シンボリックリンク・特殊ファイル・機密ファイルパスを拒否すること。
- バリデーション失敗やツール実行失敗でサーバーをクラッシュさせてはならない: 原因を明示し、出力切り詰め時にも `Next step:` アクションが欠落しない `ERROR:` 始まりのプレーン文字列を返すこと。
- サブプロセス実行は `subprocess.run(...)` を直接呼び出すこと（`subprocess.run` のエイリアス・再束縛、`**kwargs` 展開、`Popen`、`call`、`check_call`、`check_output`、`os.system`、`os.popen`、`os.spawn*`、`os.exec*`、`asyncio.create_subprocess_*` を禁止）。常に `shell=False`（または `shell` 省略）、非 `None` の明示的 `cwd`、非 `None` の明示的 `timeout`、および `capture_output=True`（または `stdout=subprocess.PIPE` / `DEVNULL`）を指定すること。読み取り専用 Git コマンドには `--no-optional-locks` を付与し、返却出力長に上限を設けてコンテキスト溢れを防ぐこと。
- 認証情報（トークン、秘密鍵、`Authorization` ヘッダー）をツール出力・例外・`stderr` ログへ漏洩させてはならない。すべての外部出力は `redact_secrets()` を通して無害化すること。
- 検証コマンドのサブプロセスからは認証情報および Git 認証環境変数（`LAPIS_MATA_*`、`GH_TOKEN`、`GITHUB_TOKEN`、`GIT_CONFIG_*`、`GIT_ASKPASS`、`SSH_ASKPASS`）を除去し、`LAPIS_MATA_CHECK_ACTIVE=1` を設定して `submit_for_review` の再帰呼び出しを遮断すること。
- `.git/config` のリモート URL を書き換えてはならず、URL やコマンド引数にトークンを埋め込んではならず、force-push（`--force` / `--force-with-lease`）を禁止し、保護ブランチ（`main`、`master`、`develop`）への直接書き込みを拒否すること。

## 検証と品質ゲート
- AI エージェントは生の `git` / `gh` コマンドを実行してはならない（`PreToolUse` フックで遮断）。代わりに `inspect_workspace` と `submit_for_review` を使用し、ブランチの作成・切り替え・削除・マージは人間に依頼すること。
- `develop` 宛ての PR タイトル・本文は**必ず日本語**で記述すること（Squash Merge 運用。PR ごとに最新 `develop` から新しいフィーチャーブランチを作成する）。
- 既存テストを削除・弱体化してはならない。独断で `# noqa` や `# type: ignore` 抑制コメントを追加してはならない。真にやむを得ない場合は作業を止めて人間の承認を先に得ること（承認済みの抑制には明示的なルール／エラーコード、インライン理由、および `CODEOWNERS` レビュー済みの `.github/cheat_guard_allowlist.toml` エントリが必須）。
- 新規挙動にはテストを書くこと（ファイルシステム／Git テストには `tmp_path` を使用し、`lapis-mata` CLI はハードコードされた絶対パスではなく `Path(sys.executable).parent / "lapis-mata"` で解決すること）。
- 完了必須ゲート: 完了報告前に `uv run poe check` を実行し、終了コード `0`（`ruff`、`ruff format`、`mypy --strict`、`lint-imports`、`pytest`）を確認すること。
