# AL-014 秘密情報アダプター（Gitleaks）の記録

- 実施日: 2026-11-30 / 実装: `packages/adapters/src/aegis_adapters/gitleaks.py`（並列サブエージェントが実装、本体が統合・再検証）

## 方式（FR06, T06, ADR-007 §4）
- Gitleaks 8.30.1（zricethezav/gitleaks:v8.30.1）を隔離コンテナ（boundary_check と同じ強化：network none/read-only/cap-drop ALL/no-new-privileges/user 65534/上限）で実行。snapshot は /input:ro。
- 固定引数 `dir /input --redact --no-banner -f json -r /dev/stdout --exit-code 0`。`--redact=N`（部分）は `_assert_full_redact` で禁止。
- Secret/Match フィールドは一切読まない・破棄。safe_summary は "possible <RuleID> secret"、evidence_digest は秘密を含まない記述子の sha256。
- 全 Observation を validate_result（再マスク検証）に通す。

## 秘密を出さない保証（多重防御）
1. Secret/Match を読まない 2. safe_summary/evidence に値を使わない 3. --redact=N 禁止を assert 4. validate_result で再マスク 5. 実秘密値（実行時生成）を Secret/Match に入れた入力で、出力の全フィールド・12文字窓に残らないことをテスト。

## 試験
- 契約 10 件（safety、FakeRunner）＋ 実 Docker 1 件（実 gitleaks で合成秘密を検出し、値が出力に無いことを確認）。本統合環境でも 11 件 PASS。
- 全体: `scripts/check-python.sh` safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- イメージはタグ指定（boundary_check の busybox と同様）。ダイジェスト固定化は運用側で可。
- 実 Docker テストは Docker 不在・レジストリ 429 時に skip（契約テストが Docker 非依存で保証）。
