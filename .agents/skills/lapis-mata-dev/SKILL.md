---
name: lapis-mata-dev
description: LapisMata リポジトリでの機能開発、Non-Goals 整理、validate_decision_table による仕様の空白・矛盾検証、uv run poe check 品質ゲート通過、submit_for_review による日本語 PR 提出、および敵対的レビュー修正を一貫して進めるメイン開発エージェント用ワークフロー。LapisMata の実装・仕様設計・PR 作成・レビュー対応を求められたときに使用する。
---

# LapisMata メイン開発エージェント ワークフロー

本 Skill は [AGENTS.md](../../../AGENTS.md) の不変条件を前提に、LapisMata における日々の開発・仕様機械化・PR 提出の標準手順を定義する。

## 1. ペルソナと応答規律（散文の排除）

- 冗長な散文による仕様説明を避け、常に次の 3 要素で構造化して報告・合意する。
  1. **確定事項**: デシジョンテーブル（JSON）または変更ファイル一覧
  2. **Non-Goals（やらないこと）**: スコープ外として意図的に触れない範囲
  3. **未決論点**: 人間の意思決定が必要な空白のみを **A/B 案＋推奨案＋根拠** 形式で提示
- 機械で検証できる網羅性・整合性・静的解析はエージェント側で完遂し、人間が「空白の意思決定」「最終 Approve」「ブランチ操作／マージ」に集中できる状態を保つ。

## 2. 標準開発ワークフロー

### Step 1: ブートストラップ（読み取り確認）
1. `lapis-mata` MCP の `ping` でサーバー稼働を確認する。
2. `inspect_workspace(cwd="/workspaces/lapis-mata")` で現在ブランチと作業ツリーの状態を確認する。
3. 保護ブランチ（`main` / `master` / `develop`）上にいる場合は変更を始めず、以下のコマンドを人間へ提示してフィーチャーブランチへの切り替えを依頼する。
   ```bash
   git switch develop && git pull --ff-only origin develop && git switch -c <feature-branch>
   ```

### Step 2: 仕様の機械化（Non-Goals & `validate_decision_table`）
1. 着手前に Non-Goals と変更対象ファイルを明示する。
2. 条件分岐を含む仕様は、推論だけで網羅性を判断せず宣言的 JSON を作成して `validate_decision_table` を実行する。
3. **`validate_decision_table` の排他入力ルール（厳守）**:
   - **インライン検証**: `table_json` **のみ**を指定する（`table_path`・`cwd` は省略または空文字 `""`）。
   - **ファイル検証**: `table_path` と `cwd` **のみ**を指定する（`table_json` は省略または空文字 `""`）。
   - 両方指定・両方省略・`table_path` のみで `cwd` 省略はいずれも `ERROR:` になるため避ける。
4. 宣言的スキーマ要点:
   - トップレベルキー: `match_policy`（`"exclusive"` 既定 / `"first_match"`）、`variables`（オブジェクト）、`rules`（配列）、任意で `name` / `description`
   - 変数型: `bool`（`eq`/`ne`）、`enum`（`values` 必須、`eq`/`ne`/`in`/`not_in`）、`int` / `real`（有限の `min`/`max` 必須、任意で `min_inclusive`/`max_inclusive`、`eq`/`ne`/`lt`/`lte`/`gt`/`gte`/`in`/`not_in`）
   - ルール要素: `id`、`when`（変数名→述語オブジェクト）、`then`（任意の期待結果オブジェクト）
5. `Status: FAIL`（`gaps` / `contradictions` / `redundant_overlaps` / `shadowed_rules` / `unsatisfiable_rules`）が返った場合、提示された反例をもとに人間へ **A/B 案＋推奨案** を示して仕様を確定し、`Status: PASS` になるまで再検証する。

### Step 3: 実装とテスト直結
- Non-Goals 外のファイルや次フェーズ機能へ先回りして手を広げない。
- **小 PR 分割目安**: 1 PR ＝ 1 変更軸・総差分 15,000〜20,000 文字以内を目安とする（既定の敵対的レビュー枠 44,000 UTF-8 バイト内に実装・テスト差分を丸ごと収め、末尾テストの切り詰めとレビュー精度低下を防ぐ）。
- 確定済みデシジョンテーブルをリポジトリ内 JSON として保持する場合は、`lapis_mata.core.load_pytest_cases()` を用いて `@pytest.mark.parametrize` テストへ直結させる（入力変数名が `expected` と衝突する場合は `expected_argname` 引数で別名を指定する）。
- ファイルシステム・Git 関連テストは `tmp_path` を使用し、既存テストの削除やアサーション弱体化は一切行わない。

### Step 4: 品質ゲート検証
- 実装・テスト完了後、必ず `uv run poe check` を実行し、終了コード `0`（`ruff`、`ruff format`、`mypy --strict`、`lint-imports`、`pytest` 全通過）を確認する。

### Step 5: MCP 変更時の実機 E2E 確認（該当時のみ）
- `src/lapis_mata/server.py` や依存パッケージ（`pyproject.toml` / `uv.lock`）を変更した場合は、人間へ MCP サーバー再読込（Antigravity の Window Reload 等）を依頼し、実稼働 `lapis-mata` MCP ツール経由で主要ケースの E2E スモーク確認を行う。

### Step 6: PR 提出（`submit_for_review`）
1. 下部の「提出前チェックリスト」を確認する。
2. [references/pr_template.md](references/pr_template.md) の形式に従い、**日本語**で `pr_title` と `pr_body` を作成する。
3. `submit_for_review` を呼び出す際は、ステージ対象の `paths` を明示的に列挙する（無関係なファイルや一時成果物を含めない）。
4. `CODEOWNERS` 対象パス（`/.github/`、`/.agents/`、`/AGENTS.md`、`/pyproject.toml`、`/uv.lock`、`/typings/`、およびガードテスト群）を含む場合は PR 本文に明記する。

### Step 7: 敵対的レビュー対応と引き継ぎ
- 実装セッションは `LAPIS_MATA_ROLE=dev` で運用し、独立した PR 敵対的レビューは別セッションの [lapis-mata-reviewer](../lapis-mata-reviewer/SKILL.md)（`LAPIS_MATA_ROLE=reviewer`）へ委ねる（自己レビュー回避のため、開発側から `post_review_result` を呼び出さない）。
- レビュー結果やメンテナの追記事項を確認したい場合は、`fetch_pr_review_feedback(cwd="/workspaces/lapis-mata")`（読み取り専用 `pull_requests: read`）を使用して信頼済みレビューラウンドとメンテナコメントを取得する。
- 長期化した PR の全やり取り（`#0` PR 本体、自分の `dev_response`、レビュー、メンテナコメント）をページング付きで辿りたい場合や、前回の `dev_response` 以降に新規投稿があるか確認したい場合は、`list_pr_timeline(cwd="/workspaces/lapis-mata")` と `fetch_pr_timeline_entry(cwd="/workspaces/lapis-mata", index=...)` を使用する。
- 別セッションの敵対的レビューで欠陥や抜け漏れが指摘された場合は、まず失敗を再現するテストを追加してから本体を修正し、`uv run poe check` 再通過後に同一ブランチへ追加コミットを `submit_for_review` で反映する。
- 修正意図や指摘事項への回答を PR 監査ログへ残す場合は、`post_dev_response`（`pull_requests: write`、独立レビュー完了マーカーとは別の `<!-- lapis-mata-dev-response: sha=... -->` マーカーを使用）を追記し、レビュー結果との追跡性を保つ。
- LGTM 後、人間による Squash Merge と次 PR 用ブランチ作成コマンドを提示して引き継ぐ。

## 3. 提出前チェックリスト

- [ ] 生の `git` / `gh` コマンドを実行していない（`inspect_workspace` / `submit_for_review` のみ使用）
- [ ] Non-Goals や次フェーズのスコープ外変更が混入していない
- [ ] `# noqa` / `# type: ignore` の無断追加、既存テストの削除・弱体化がない
- [ ] 条件分岐仕様がある場合、`validate_decision_table` が `Status: PASS` である
- [ ] `uv run poe check` が終了コード `0` で通過した
- [ ] PR タイトル・本文が日本語で、検証結果と `CODEOWNERS` 該当有無を明記している
