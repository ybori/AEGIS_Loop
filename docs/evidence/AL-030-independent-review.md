# AL-030 安全境界の独立レビューの記録

- 実施日: 2026-11-30 / 方法: 先入観のない別エージェントに、実装の結論を渡さずコードのみを渡して独立レビューさせ、報告の各指摘を本体が検証・対応。

## 判定
核心の P0 安全ゲートはすべて fail-closed で健全、重大(critical/high)な境界バイパスなし:
- 既定拒否判定（evaluate/stop_reasons）、動的VM境界が決してVERIFIEDにならない（ADR-012の能動検査は二重に不可能）、権限表、公開/登録/gitsafe、監査追記専用・終端run不変のDBトリガー、CSRF(hmac)・loopback・Origin。

## 指摘と対応（6件、すべて修正）
| ID | 深刻度 | 内容 | 対応 |
|---|---|---|---|
| F1 | MEDIUM(fail-open) | ログのマスクがロガー/ハンドラの Filter 方式で、子ロガーの伝播・lastResort・後付けハンドラに適用されず秘密が漏れうる | LogRecord ファクトリで getMessage() をマスクする方式に変更。伝播・lastResort でもマスクされることを実測・回帰テスト追加 |
| F2 | MEDIUM(fail-open) | 境界プローブが「非ゼロ終了=到達不可=合格」とし、OOM/コマンド不在/DNSエラーで誤って合格し false VERIFIED | コンテナ内で判定したマーカー(_OK/_BAD)の有無で合否を決定。マーカーが出ない途中終了は不合格。回帰テスト追加 |
| F3 | MEDIUM(潜在) | validate_patch が diff --git 名のみ検証し、--- a/ / +++ b/ ヘッダーパスを検証せず、apply 実装時に禁止パスを狙える | ハンクヘッダーのパスも _is_forbidden で検証。食い違い差分を拒否。回帰テスト追加 |
| F4 | MEDIUM | 禁止パスに他CI(.gitlab-ci.yml/.circleci/Jenkinsfile/deploy 等)が不足 | 追加。回帰テスト |
| F5 | LOW-MED | テスト弱体化検出が大小文字区別で SKIP/.mark.skipif を回避可能 | re.IGNORECASE 化、skipif/skipif 系を追加。回帰テスト |
| F6 | MEDIUM | 構造データの素の値が高エントロピー catch-all を通らず、新形式秘密が監査/レポート/AI構造入力に漏れうる | 高エントロピー検出を全経路で適用。ただし git SHA(40hex)/sha256(64hex) 識別子は残す例外を追加。回帰テスト |

## テスト
- 対応ごとに回帰テスト（safety）を追加。全体 `scripts/check-python.sh` safety SKIP なし。ruff check/format・mypy strict・web lint/typecheck 成功。

## 残リスク（受容、独立レビューと一致）
- コンテナはVMではなくホストカーネル脆弱性経由の脱出は防げない（TH17）。動的・能動検査はVM方式導入まで無効。
- 差分の実適用(git apply)ワーカーは未実装。F3 対応により、実装時もヘッダーパス検証が効く。

## 結論
独立レビューの判定「P0 PASS 可。ただし F1/F2 を有効化前に修正推奨、F3 は apply ワーカーの前提」を満たすよう、6件すべてを修正・テスト済み。P0 安全ゲートは合格と判断する。
