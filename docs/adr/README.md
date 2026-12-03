# ADR 一覧

ADR-001〜006 は [04-references.md](../04-references.md) に記載の初期決定。ADR-007 以降は AL-001 の技術検証で追加。

| ID | タイトル | 状態 | Issue |
|---|---|---|---|
| ADR-001 | モデルを交換可能にする | 採用 | — |
| ADR-002 | MVP はローカル単一利用者 | 採用 | — |
| ADR-003 | 検査ツールを独立アダプター化 | 採用 | — |
| ADR-004 | AI 出力は修正案のみ | 採用 | — |
| ADR-005 | 検査・再検証・公開の権限分離 | 採用 | — |
| ADR-006 | スコアより検査範囲と証跡 | 採用 | — |
| [ADR-007](ADR-007-scanner-versions.md) | 検査ツールの固定版と取り込み方式 | 提案（レビュー待ち） | AL-001 |
| [ADR-008](ADR-008-runtime-stack.md) | 実装スタックの固定版 | 提案（レビュー待ち） | AL-001 |
| [ADR-009](ADR-009-isolation-and-platform.md) | 静的検査の実行隔離と対応 OS | 提案（レビュー待ち） | AL-001 |
| [ADR-010](ADR-010-db-schema-additions.md) | DB スキーマの設計書からの追加・変更 | 提案（レビュー待ち） | AL-004 |
| [ADR-011](ADR-011-plain-language-ux.md) | 開発者と非開発者の両方に伝わる表示 | 採用 | AL-032, AL-033 ほか |
| [ADR-012](ADR-012-active-testing.md) | 能動検査・ファジング・AI攻撃計画（自己所有限定） | 採用 | AL-034〜037 |
| [ADR-013](ADR-013-apply-and-test-execution.md) | 差分の隔離適用と固定テストの実行境界 | 提案（レビュー待ち・実装済み） | AL-038 |
| [ADR-014](ADR-014-test-dependencies.md) | 固定テスト用の依存パッケージ導入 | 提案（レビュー待ち・実装済み） | AL-042 |
| [ADR-015](ADR-015-model-providers.md) | AI モデルの接続先（ローカル/クラウドの任意モデル） | 提案（レビュー待ち・実装済み） | AL-043 |
| [ADR-016](ADR-016-remove-manual-verify.md) | 手入力の検証 API の廃止（verify-run に一本化） | 提案（レビュー待ち・実装済み） | AL-021 AL-038 |
| [ADR-017](ADR-017-additional-sast-and-rule-licenses.md) | 2 つ目の静的解析器（Bandit）と公開ルール集の利用可否 | 提案（レビュー待ち・実装済み・既定無効） | — |
| [ADR-018](ADR-018-interprocedural-analysis.md) | 関数・ファイルをまたぐ追跡（ラッパー推定 + 生成規則。Opengrep は保留） | 提案（レビュー待ち・実装済み） | AL-012 AL-040 |
| [ADR-019](ADR-019-opengrep-interfile.md) | Opengrep による関数・ファイルをまたぐ taint 追跡（ADR-018 の保留事項の決定） | 提案（レビュー待ち・実装済み・既定無効） | AL-012 AL-040 |
| [ADR-020](ADR-020-verification-first-and-external-findings.md) | 役割の明確化と外部の検出結果（SARIF）・再現テストによる判定 | 提案（レビュー待ち） | AL-044 AL-045 |
| [ADR-021](ADR-021-ai-deep-audit.md) | AI 深掘り監査（試作）: コードの地図・経路の切り出し（§K）と AI レビュー（§L）、取り込み経路（§M） | 提案（レビュー待ち・§K/§L/§M 実装済み） | AL-048 AL-049 AL-051 |
| [ADR-022](ADR-022-agent-cli-providers.md) | ローカルの AI エージェント CLI（Claude Code / Codex）を利用者自身のサブスクで使う接続口 | 提案（レビュー待ち・実装済み・既定無効） | AL-050 |
| [ADR-023](ADR-023-redaction-identifier-tokens.md) | AI 送信用マスクで識別子形のトークンを高エントロピー判定から外す | 提案（人のレビュー待ち・未実装） | AL-049 |
| [ADR-024](ADR-024-container-isolation-for-active-testing.md) | 能動検査の隔離を VM 必須からコンテナラボにも広げる | 採用（2026-12-01 利用者決定） | AL-034 AL-035 AL-036 |
| [ADR-025](ADR-025-encrypted-backup-restore.md) | 管理 DB の暗号化バックアップと復元（AES-256-GCM + 鍵ファイル） | 採用（2026-12-02 利用者決定・AL-070 で実装） | AL-055 AL-070 AL-027 |
| [ADR-026](ADR-026-out-of-process-test-observation.md) | テスト結果の偽装への対策（監督者方式は判定の偽装を防がない。判定をテストの外に置く再現テストを推奨） | 採用（2026-12-02 利用者決定: 推奨案と Q1〜Q4 の推奨回答。AL-072 で実装、案 G は AL-073 で試作・追記） | AL-071 AL-072 AL-073 AL-057 |
| [ADR-027](ADR-027-permissions-table-reality.md) | 権限表を実態に合わせる（宣言の明示と実態の台帳、外向き通信の集約は後続） | 採用（2026-12-02 利用者決定・AL-074 で実装。Codex の集約プロキシ・依存導入器のコンテナ化は後続） | AL-071 AL-053 AL-074 |
| [ADR-028](ADR-028-split-container-acceptance.md) | 受け入れ設定を静的検査の境界とテスト実行に分け、取り込みを `import_findings` にする | 採用（2026-12-02 利用者決定・AL-075 で実装） | AL-071 AL-075 AL-053 |
| [ADR-029](ADR-029-hunk-count-mismatch-fixtures.md) | ハンクの行数の厳密な照合と、既存の試験の行数の合わない差分の扱い | 採用（2026-12-02、利用者の「推奨で進めて」により案 A・Q2 は直す。AL-079 で実装） | AL-079 |
| [ADR-030](ADR-030-semgrep-default-ignores.md) | Semgrep の既定の除外と大きさの上限（案 C: 既定の除外を外し上限 1 MB を明示。欠けの記録は併用） | 採用（2026-12-02、利用者の「すべて推奨で検証を進めて」により案 C。AL-085 で実装） | AL-085 AL-082 |
| [ADR-031](ADR-031-code-graph-queries.md) | コードのグラフ（呼び出し・データの流れ・関数の要約）と、AI からの決まった問い合わせ（codemap を拡張、メモリ上、自由な問い合わせ言語なし） | 採用（2026-12-02、利用者の「すべて推奨で検証を進めて」により推奨案。実装は AL-088） | AL-087 AL-088 AL-090 |
| [ADR-032](ADR-032-ai-probe-selection.md) | AI の指摘を能動検査で裏付けるとき AI に任せる範囲（固定のカタログの項目と登録済みの入口の id の組を選ぶだけ。P0 完了まで製品に結線しない） | 採用（2026-12-02、利用者の「すべて推奨で検証を進めて」により推奨案。測定は AL-091） | AL-087 AL-091 |
| [ADR-033](ADR-033-deep-analysis-mode.md) | 深い分析モード（対象のコードを全部 AI に読ませる）を最小範囲の原則の例外とする条件（既定は無効・対象ごとの承認と費用の見積もり・上限・同じマスク・記録・出力は未検証の仮説のまま。P0 完了まで製品に結線しない） | 採用（2026-12-02、利用者の「推奨で進めて」により推奨案。測定は AL-097。2026-12-03 の追記で W4 は B のまま） | AL-090 AL-097 |

状態「提案」は人間レビュー前。採用への変更はレビュー記録とともに行う。
