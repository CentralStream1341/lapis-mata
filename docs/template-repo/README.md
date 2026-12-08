# LapisMata 薄い Template リポジトリ連携ガイド（Track B）

> [!IMPORTANT]
> 本リポジトリ（`CentralStream1341/lapis-mata`）は **Core リポジトリ** として維持し、GitHub の「Template repository」へは変換しません。
> 新規プロジェクト初期化用の薄い雛形は、別リポジトリ（例: `CentralStream1341/lapis-mata-template`）として作成し、本ディレクトリ配下の最小構成ファイルを配置して Core をバージョン指定（タグまたはコミット SHA）で外部参照します。

## 1. Core が提供する Reusable Workflows（`workflow_call`）

| Workflow | 用途 | 必須権限 | 必須チェック対象 |
| :--- | :--- | :--- | :--- |
| `.github/workflows/reusable-python-ci.yml` | Python + `uv` 1コマンド品質ゲート（固定 `poe` / `make` のみ、任意シェル実行禁止） | `contents: read` | `ci` 集約チェックに含める |
| `.github/workflows/reusable-cheat-guard.yml` | 信頼済み Core の `check_pr_diff.py` による PR チート差分検知 | `contents: read` | `ci` 集約チェックに含める |
| `.github/workflows/reusable-adversarial-review.yml` | PR 上のラウンド別敵対的レビュー自動投稿（安全縮退・フォーク PR 遮断） | `contents: read`, `pull-requests: write` | **Branch Protection 必須チェックに含めない** |

## 2. 別リポジトリ（薄い Template）セットアップ手順

1. GitHub で新規リポジトリ（例: `lapis-mata-template`）を作成し、Settings → General で **Template repository** を有効化する。
2. `docs/template-repo/files/` 配下の 4 ファイルを、その新規リポジトリのルートへそのままコピーする:
   - `.github/workflows/ci.yml`
   - `.github/workflows/adversarial-review.yml`
   - `.github/CODEOWNERS`
   - `AGENTS.md`
3. 各ファイル内のプレースホルダーを置換する:
   - `<LAPIS_MATA_CORE_REF>`: 参照したい `CentralStream1341/lapis-mata` の固定リリース（例: `v0.1.0` または 40 桁コミット SHA）。**`uses: ...@<REF>` と `with.core_ref` を必ず同じ固定値へ揃えること**（`main` や `develop` のような浮動ブランチ参照は禁止）。
   - `@YOUR_GITHUB_OWNER`: `.github/CODEOWNERS` の人間オーナー名。
4. Template から新規プロジェクト（「Use this template」）を作成した後の初期設定:
   - **Branch Protection（`develop` / `main`）**:
     - Required status checks に **`ci`** のみを登録する（`adversarial-review` は必須にしない）。
     - Require review from Code Owners を有効化する。
     - Allow force pushes / Allow auto-merge は無効のまま維持する。
   - **Repository Secrets**:
     - PR 敵対的レビューを有効化する場合は `GEMINI_API_KEY` を登録する（未設定でも `adversarial-review` は安全にスキップし、CI を落とさない）。
