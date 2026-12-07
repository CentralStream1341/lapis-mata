# lapis-mata

決定論的な品質ゲート・仕様の網羅性検証・敵対的レビューを組み合わせた、自律型 On-Loop 開発基盤（**LapisMata**）の MCP サーバーです。

## 開発・検証コマンド

```bash
# 1コマンド品質ゲート（ruff / ruff format / mypy --strict / lint-imports / pytest）
uv run poe check

# MCP Inspector による単体デバッグ（DevContainer は 6274 / 6277 をポートフォワード済み）
uv run poe dev
```

## Antigravity への MCP サーバー接続（DevContainer 内運用）

DevContainer 再ビルド時も既存ユーザー設定を破壊せず再現できるよう、以下で環境に応じた `mcp_config.json` スニペットを出力できます。

```bash
uv run poe mcp-config
```

出力された `lapis-mata` エントリをコンテナ内の `~/.gemini/config/mcp_config.json` の `mcpServers` 配下へマージしてください（既存設定がある場合は上書きせず該当キーのみ追加）。
