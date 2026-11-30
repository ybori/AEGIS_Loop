# AL-031 配布・ドキュメント・リリース判定の記録

- 実施日: 2026-11-30 / 成果物: LICENSE(Apache-2.0)、docs/release-checklist.md、docs/licenses-python.md、docs/licenses-node.md、README 更新、scripts/gen_licenses.py

## 内容（FR01, FR15, FR17, NFR08）
- OSS ライセンスを Apache-2.0 に決定（利用者選択）。LICENSE を配置、各 pyproject/package.json に明記。
- 依存ライセンス一覧を生成: Python 31件・Node 332件、いずれも UNKNOWN 0。
- リリース判定（docs/release-checklist.md）: P0 全件 REVIEW、独立レビュー(AL-030)済、計測(AL-029)済、停止・復旧手順あり。未実施項目（VM隔離・実適用ワーカー・UX理解度・復元テスト・他OS・ツールライセンス法務）を明示。
- 配布ゲート: 検査ツールのライセンスが法務確認前のため scanners.lock の distribution_allowed() は False（T22、意図どおり）。

## 試験（tests/unit/test_release_gate.py、全件 safety、3件 PASS）
ライセンス関連ファイルの存在、依存一覧に UNKNOWN が無い、未確認ライセンスの間は配布不可。
全体: `scripts/check-python.sh` safety SKIP なし。ruff check/format・mypy strict・web build 成功。

## 判定
- 開発・自社内利用: 可。
- 公開配布・本番相当: 保留（checklist の未対応項目、特にツールライセンス法務確認が前提）。
