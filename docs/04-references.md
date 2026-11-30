# 04 技術調査・意思決定記録

2026-11-30。公開情報と前段の調査に基づく候補。実行検証、全ソース監査、ライセンスの法務確認は未実施。

| 候補 | 参照URL | 採用判断 |
|---|---|---|
| OWASP ASVS | https://owasp.org/projects/ASVS/ | 5.0.0を基準候補。全要件への適合は主張しない |
| ZAP | https://www.zaproxy.org/docs/automate/automation-framework/ | 受動検査のみ。既定設定や通信範囲は技術検証 |
| ZAP Baseline | https://www.zaproxy.org/docs/docker/baseline-scan/ | 参考。既定の探索動作をそのまま許可せず、固定テスト通信のみ観察 |
| Semgrep | https://github.com/semgrep/semgrep | 静的解析候補。エンジン/ルール別のライセンス確認 |
| Trivy | https://github.com/aquasecurity/trivy | 依存・設定の検査候補 |
| Gitleaks | https://github.com/gitleaks/gitleaks | 秘密情報検査。マスクを独立検証 |
| DefectDojo | https://github.com/DefectDojo/django-DefectDojo | 指摘管理の参考。MVPでは導入せず |
| GitHub Code Security | https://github.com/security/advanced-security/code-security | PR中心のUXを参考 |
| Aikido | https://www.aikido.dev/ | 継続的セキュリティ製品として比較候補 |
| StackHawk | https://www.stackhawk.com/ | 開発フロー統合の比較候補 |
| Snyk | https://snyk.io/ | トリアージ・依存管理の比較候補 |

## ADR
- ADR-001: モデルを交換可能にする。Carbonの利用可否・性能・料金は今回確認しきれていないので採用必須としない。
- ADR-002: MVPはローカル単一利用者。SaaS化とマルチテナントは保留。
- ADR-003: 検査ツールを独立アダプター化。フォークは技術検証とライセンス判断後。
- ADR-004: AI出力は修正案のみ。自動攻撃、任意ツール実行、無承認変更を対象外とする。
- ADR-005: 検査・再検証・公開の権限を分離。隔離を保証できない場合は静的検査のみ。
- ADR-006: スコアより検査範囲と再現可能な証跡を優先。

## 未決事項
対応OS/VM方式、ツールの固定バージョン、実際のサブスク/API契約、OSSライセンス、ブランド商標、公開前のセキュリティレビュー。AL-001〜003で決定記録を作る。実装前に確認が必要な事項であり、仕様上の仮定と区別する。
