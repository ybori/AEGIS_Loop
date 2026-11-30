# AL-009 隔離境界の検証の記録

- 実施日: 2026-11-30 / 環境: linux/amd64, Docker 29.9.3（cgroup v1）。VM 隔離方式なし。
- 実装: `aegis_core.isolation`（境界仕様と判定、純粋）、`apps/api/src/aegis_api/boundary_check.py`（実測）、`boundaries.py`（起動時測定と提供）

## 方式（FR03, NFR01, ADR-009, ADR-012）
- 境界種別ごとに必須プローブを定義し、**全て success のときだけ VERIFIED**。1つでも失敗/未実施なら
  FAILED/UNVERIFIED とし、動的・能動機能を無効にする。
- 静的コンテナ境界の必須プローブ: 外部ネットワーク到達不可・ホストループバック到達不可・
  クラウドメタデータ到達不可・入力/ルート書込不可・非root（権限昇格不可）・使い捨て。
- 動的 VM 境界の必須プローブ: 上記に加え「egress が登録対象のみに固定」。本環境は VM 方式が無いため
  この固定を提供できず、動的 VM 境界は常に VERIFIED にならない（能動検査は無効）。
- 起動時に静的境界を実測して保持。利用者が設定で受け入れていても、実測が FAILED なら VERIFIED にしない
  （設定は実測を上書きできない）。測定不能（Docker 不可・例外）は UNVERIFIED（安全側）。
- docker 引数は固定テンプレート。対象リポジトリ・AI 出力を引数に使わない。

## 実機確認（Docker 29.9.3, busybox:1.37.0）
```
PASS no_external_network   PASS no_host_loopback   PASS no_cloud_metadata
PASS readonly_input        PASS dropped_privileges PASS ephemeral_cleanup
status: verified
```
ハードニングを外した弱い環境（network 有・root・書込可）では:
```
FAIL no_external_network  FAIL readonly_input  FAIL dropped_privileges  → status: failed（VERIFIED にならない）
```

## 試験
| 層 | 試験 | 内容 |
|---|---|---|
| 判定（safety, Docker 非依存） | tests/unit/test_isolation.py | 全必須 success で VERIFIED、1つ欠け/失敗で UNVERIFIED/FAILED、動的は egress 固定必須 |
| チェッカ（safety, 偽ランナー） | tests/unit/test_boundary_check.py | network/metadata 到達・書込可・root・タイムアウトで VERIFIED にならない、VMは常に未VERIFIED |
| 実 Docker（環境依存・skip 可） | tests/integration/test_boundary_docker.py | 実コンテナで静的 VERIFIED、動的は未 VERIFIED |

T03「確認不能なら実行不可」は、boundaries が UNVERIFIED を返し、AL-007 の評価が
`boundary_not_verified` で動的・能動を拒否することで担保（test_dynamic_scan_denied_boundary_unverified）。

全体: `scripts/check-python.sh` 233 passed（Docker 非依存で全て safety 判定、約20秒）、safety SKIP なし。

## 既知制限・残リスク
- 本環境はコンテナ境界のみ。コンテナは VM ではなく、ホストカーネル脆弱性経由の脱出は防げない（TH17、残余リスク）。
- 動的・能動検査（AL-015, AL-034〜037）は VM 隔離方式の導入まで無効。VM 方式（Firecracker/QEMU 等）は未選定・未実装。
- プローブは代表的な到達経路のみを確認する。全経路の網羅は保証しない（AL-030 の独立レビュー対象）。
