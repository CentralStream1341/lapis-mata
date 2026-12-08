# 日本語 PR テンプレート（`develop` 宛て）

`submit_for_review` に渡す `pr_title` と `pr_body` は以下の構成を基本とする。

## `pr_title` 例

- `feat(citrinitas): Non-Goals Issue Form とメイン開発エージェント Skill を追加`
- `fix(decision-table): ゼロ指数リテラルと深い JSON 入力に対する DoS 防御を強化`

## `pr_body` テンプレート

```markdown
## 概要
- <今回の PR で達成する変更を 1〜3 行で簡潔に記載>

## 変更内容
- `<path/to/file>`: <変更の要点>
- `<path/to/test>`: <追加したテスト観点>

## Non-Goals（今回やらないこと）
- <意図的にスコープ外とした項目>

## 仕様検証・品質ゲート
- `validate_decision_table`: <`Status: PASS`（対象仕様がある場合）または「該当なし（条件分岐仕様なし）」>
- `uv run poe check`: 終了コード `0`（`<passed 件数> passed`）
- 実機 MCP E2E: <実施結果、または「該当なし（`server.py`・依存変更なし）」>

## CODEOWNERS 確認
- 該当パス: <`/.github/`, `/.agents/` 等を列挙、または「なし」>
- 既存テストの削除・弱体化、無断の `# noqa` / `# type: ignore` 追加: なし

## 次工程メモ
- <マージ後に切り出す次ブランチや残タスクがあれば記載>
```
