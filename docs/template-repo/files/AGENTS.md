# プロジェクト開発規約（LapisMata On-Loop Template）

## スコープと Non-Goals
- すべての機能開発は Non-Goals（やらないこと）を明示してから着手する。
- 条件分岐仕様は宣言的デシジョンテーブル JSON で定義し、`validate_decision_table` の `Status: PASS` を確認してから実装する。
- 禁止事項:
  - 自動マージ（auto-merge）および force-push（`--force` / `--force-with-lease`）
  - `pull_request_target` の使用、およびフォーク PR への API シークレット露出
  - 既存テストの削除・弱体化、無断の `# noqa` / `# type: ignore` 追加

## 検証と品質ゲート
- AI エージェントは生の `git` / `gh` コマンドを実行せず、`inspect_workspace` と `submit_for_review` を使用する。
- 完了報告前に 1 コマンド品質ゲート（`uv run poe check` または `make check`）を実行し、終了コード `0` を確認する。
- 保護ブランチ（`main` / `develop`）へ直接書き込まず、PR 経由でマージする。
