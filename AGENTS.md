# LapisMata 開発規約

## 現在のフェーズとスコープ
- 現在のフェーズ: **Phase 3（Citrinitas — 知性の覚醒 / 入口の機械化）**。
- スコープ内: `validate_decision_table` MCP ツール（宣言的 JSON スキーマ、離散直積＋`z3-solver` SMT による空白・重複・矛盾・到達不能ルール検知、DoS・タイムアウト・パス安全性境界、`pytest.mark.parametrize` 連携用テストケース生成）、Non-Goals 入り GitHub Issue Forms（`.github/ISSUE_TEMPLATE/`）、およびメイン開発エージェント用ペルソナ／ワークフロー Skill（`.agents/skills/`）。
- `.agents/docs/` は長期ロードマップ（Phase 1〜4）を記述している。明示的な指示がない限り、Phase 4 やスコープ外機能（GitHub Actions 上での AI PR 敵対的レビュー自動化、`on-loop-core` / `on-loop-template` 分離、Langfuse / メトリクス収集、汎用 GitHub API 読み書きラッパー、任意検証コマンド実行ランナー、force push、auto-merge）を先回り実装してはならない。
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
