# AL-013 依存・設定アダプター（Trivy）の記録

- 実施日: 2026-11-30 / 実装: `packages/adapters/src/aegis_adapters/trivy.py`（並列サブエージェント実装、本体が統合）

## 方式（FR05, T05, ADR-007）
- Trivy 0.76.2 を隔離コンテナ（network none/read-only/cap-drop ALL/no-new-privileges/user 65534/上限）で実行。snapshot と DB キャッシュを :ro マウント、`--skip-db-update --offline-scan`。
- 脆弱性 DB は信頼済み管理工程（fetch_db、ネットワークあり）だけが取得。検査コンテナはネットワークなし。
- DB 鮮度（metadata.json の UpdatedAt/NextUpdate）を読み、欠落/NextUpdate 超過なら status=partial＋鮮度ノート。「未検出＝安全」とは判定しない（受入基準）。鮮度は常に db_updated_at に記録。
- 脆弱性→Category.COMPONENTS、設定不備→Category.CONFIG。validate_result で再マスク検証。

## 試験
- 契約 13 件（safety、FakeRunner と偽 DB metadata：fresh→success、stale/欠落→partial+note、nonzero→error、planted secret→UnsafeObservation など）PASS。
- 実 Docker 1 件：本環境ではエージェントプロキシの TLS 介在でコンテナ内 Trivy が DB をダウンロードできず graceful skip（ロジックは契約テストで担保）。egress のある CI 環境で実行可能。

## 既知制限
- 実 Docker テストは本サンドボックスのプロキシ CA 不信頼により未実行（skip）。本番 fetch_db に MITM-CA 配管は入れない方針。
