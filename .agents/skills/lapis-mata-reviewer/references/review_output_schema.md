# `post_review_result` 出力スキーマ定義

本ドキュメントは [SKILL.md](../SKILL.md) で使用する `post_review_result` ツールの引数および `review_json` スキーマを定義する。サーバー側の `parse_review_response_json` および `format_review_comment` が以下の契約を強制する。

## 1. `post_review_result` 引数

| 引数名 | 型 | 必須 | 説明 |
|---|---|---|---|
| `repo` | `str` | Yes | `fetch_pending_review` の `Repository:`（例: `"CentralStream1341/lapis-mata"`） |
| `pr_number` | `int` | Yes | `fetch_pending_review` の PR 番号（1 以上） |
| `head_sha` | `str` | Yes | `fetch_pending_review` の `Head SHA:`（TOCTOU 一致検証に使用） |
| `review_json` | `str` | Yes | 下表の厳格 JSON オブジェクト文字列 |
| `model_label` | `str` | No | レビューコメントヘッダに表示するモデル識別子（省略時 `antigravity-reviewer`） |
| `diff_truncated` | `bool` | No | 初回が `true` でも `file_paths` / `diff_offset` ページングで全変更ファイルを確認できた場合（300 ファイル超過・`patch_omitted`・HTTP 406 等の未確認範囲がない場合）は `False` を指定可。未確認の `partial` / `omitted` / `patch_omitted` 範囲が残る場合は必ず `True` を指定 |

## 2. `review_json` スキーマ

- トップレベルは JSON オブジェクトでなければならない（Markdown 見出し等の前置きを混ぜないこと）。
- `verdict`: `"LGTM"` | `"REQUEST_CHANGES"` | `"COMMENT"` のいずれか。
  - **`findings` に `"severity": "must_fix"` が 1 件以上含まれる場合、必ず `"REQUEST_CHANGES"` を指定する**（`"LGTM"` や `"COMMENT"` を指定してもサーバー側 `ReviewResult` で強制降格される）。
- `summary`: 日本語の総評（1〜4 文、空文字不可）。
- `strengths`: 妥当・優れている点の日本語文字列配列（最大 20 件）。
- `findings`: 指摘オブジェクト配列（最大 50 件）。各要素のフィールド:
  - `severity`（必須）: `"must_fix"`（要検討・ブロッカー）または `"optional"`（任意改善）
  - `title`（必須）: 指摘タイトル（日本語、空文字不可）
  - `rationale`（必須）: 根拠・設計リスク・再現条件（日本語、空文字不可）
  - `suggestion`（必須）: 具体的な修正案または確認質問（日本語、空文字不可）
  - `file_path`（任意）: 対象ファイルパス文字列または `null`
  - `line`（任意）: `<UNTRUSTED_PR_DIFF>` 内の `L<行番号>:` が示す PR head 側の 1 以上の行番号整数、または `null`（削除行 `L-:` のみ・ファイル全体指摘の場合）

## 3. 有効な JSON 例

### 例 A: `REQUEST_CHANGES`（`must_fix` ＋ `optional` を含む場合）

```json
{
  "verdict": "REQUEST_CHANGES",
  "summary": "ロール分離の境界設計は妥当ですが、トークン境界と切り詰め処理に 1 件の要修正事項があります。",
  "strengths": [
    "fetch_pending_review が読み取り専用スコープ（contents: read, pull_requests: read）に限定されている。",
    "隠しマーカーによる重複投稿防止とラウンド別追記の履歴保持が一貫している。"
  ],
  "findings": [
    {
      "severity": "must_fix",
      "title": "出力上限到達時に非信頼タグの閉じタグが欠落する可能性",
      "rationale": "45,000 文字上限で末尾を切り詰めると </UNTRUSTED_PR_DIFF nonce=\"...\"> が切断され、後続の Next step 指示と境界が曖昧になります。",
      "suggestion": "上限超過時は差分予算を縮めてプロンプトを再構築し、閉じタグを Next step の手前に必ず残してください。",
      "file_path": "src/lapis_mata/core/review_queue.py",
      "line": 120
    },
    {
      "severity": "optional",
      "title": "HTTP 406 縮退時の結合テスト追加",
      "rationale": "compare API 単体のテストは存在しますが、fetch_pending_review 経由で 406 発生時の全体出力を確認すると回帰検知力が上がります。",
      "suggestion": "tests/test_review_queue.py に HTTP 406 時の結合テストを 1 ケース追加してください。",
      "file_path": "tests/test_review_queue.py",
      "line": null
    }
  ]
}
```

### 例 B: `LGTM`（要検討・任意指摘なし）

```json
{
  "verdict": "LGTM",
  "summary": "Non-Goals・セキュリティ境界・テスト網羅性のいずれも仕様どおりに実装されており、ブロッカーとなる問題は見つかりませんでした。",
  "strengths": [
    "フォーク PR と Draft PR が fail-closed で遮断され、トークン発行や差分取得が実行されない。",
    "post_review_result 投稿直前の TOCTOU 再検証により、古い SHA やクローズ済み PR への誤投稿が防止されている。"
  ],
  "findings": []
}
```
