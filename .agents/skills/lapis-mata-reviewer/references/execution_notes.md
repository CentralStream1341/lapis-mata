# 敵対的レビュー実行方式の設計メモ・課題・TODO

本書は、LapisMata における PR 敵対的レビューの**標準運用（プル型 MCP レビューキュー）**と**オプション実行境界（GitHub Actions ＋外部 LLM API）**の位置づけ、ならびに実機運用で判明した課題・今後の拡張 TODO を記録する。

## 1. 標準運用: プル型 MCP レビューキュー（デフォルト）

`lapis-mata` リポジトリ本体では、`.github/workflows/adversarial-review.yml` による `pull_request` 自動発火を廃止し、ローカル Antigravity（`/schedule` または手動実行）が [lapis-mata-reviewer](../SKILL.md) Skill 経由でレビュー対象 PR を取得・評価・投稿する **プル型構成** を標準とする。

- **MCP ツール境界**: `fetch_pending_review`（読み取り専用: `contents: read`＋`pull_requests: read`）および `post_review_result`（投稿専用＋TOCTOU 再検証: `pull_requests: write`）
- **ロール分離**: 開発セッションは `LAPIS_MATA_ROLE=dev`、レビューセッションは `LAPIS_MATA_ROLE=reviewer` で起動し、自己レビュー偽装を機械的に遮断する
- **PR 監査ログ互換性**: GitHub Actions 側と同一の隠しマーカー `<!-- lapis-mata-review: sha=... -->` とラウンド別追記形式を共有し、同一コミット SHA への重複投稿を防ぐ

## 2. GitHub Actions ＋外部 API 実行方式で判明した運用課題

PR 3〜PR 4 の実機検証において、GitHub Actions から外部 LLM API（`GeminiReviewProvider`）を同期呼び出しする方式には次の実運用上の摩擦・制約が確認された。

1. **GitHub Actions 実行時間（Free プラン枠・タイムアウト制約）**:
   - リトライや 60 秒超の API 応答待ちにより CI ランナーが長時間占有され、GitHub Free プランの月間実行分数枠（Actions minutes）を圧迫しやすい。
   - 複数モデルのフォールバック直列試行は最悪所要時間をさらに押し上げる。
2. **外部 API のピーク帯不安定性（HTTP 503 `UNAVAILABLE` / レイテンシスパイク）**:
   - 特定時間帯に `HTTP 503` やタイムアウトが連続し、Actions ジョブが `Degraded (Fail-Open)` へ縮退して有効なレビューが付かないケースが多発した。
3. **二重発火・コスト競合の回避**:
   - リポジトリ標準をプル型（サブスクリプション／ローカル実行モデル）へ一本化するため、自動発火ワークフロー `.github/workflows/adversarial-review.yml` を撤去し、必要な外部呼び出し元のみが明示的 `core_ref` 指定で [reusable-adversarial-review.yml](../../../../.github/workflows/reusable-adversarial-review.yml) を選択利用する構造へ整理した。

## 3. オプション接続境界と TODO（今後の外部 API サービス拡張）

既存の Actions 実行境界（[reusable-adversarial-review.yml](../../../../.github/workflows/reusable-adversarial-review.yml)・[run_adversarial_review.py](../../../../.github/scripts/run_adversarial_review.py)・[review_provider.py](../../../../src/lapis_mata/core/review_provider.py)）は Core にそのまま温存し、無人 CI 実行や別リポジトリのオプトイン利用に備える。

### TODO: `ReviewProvider` 接続先の外部 API サービス追加

- [ ] `src/lapis_mata/core/review_provider.py` の `ReviewProvider` Protocol を実装する追加プロバイダ（例: Anthropic API / OpenAI API / Vertex AI / OpenAI 互換エンドポイントなど、任意の外部 API サービス）をオプション接続先として拡張する
- [ ] `reusable-adversarial-review.yml` / `run_adversarial_review.py` から `provider` 入力で切り替えられるようにしつつ、以下の不変条件をすべてのプロバイダで必須とする:
  - HTTPS ＋ホスト完全一致（SSRF 許可リスト）およびリダイレクト全面拒否
  - API キーのヘッダ／環境変数分離と `redact_secrets()` による完全秘匿
  - `timeout`・レスポンスバイト上限・`max_output_tokens` 上限・`parse_review_response_json()` による厳格検証
  - API 障害時およびシークレット未設定時の安全な縮退（fail-open、Branch Protection 必須チェックへの非結合）
  - 実行時間消費・タイムアウト上限の最適化（長時間待機を避け、CI ジョブ時間を浪費しないバックオフ／並列設計）

### TODO: MCP ツール入力インターフェースの改善

- [ ] `post_review_result` についても、`post_dev_response`（PR A-3.6）で採用した軽量な構造化引数形式（厳格 JSON 文字列 1 本の構築・エスケープを LLM 側へ要求せず、トップレベル引数＋リストで受け取る形式）へ将来的に揃えることを検討する（JSON 組み立てミスによる再送・トークン浪費を削減するため）。

## 関連ドキュメント

- [AGENTS.md](../../../../AGENTS.md)
- [lapis-mata-reviewer SKILL.md](../SKILL.md)
- [reviewer_setup.md](reviewer_setup.md)
