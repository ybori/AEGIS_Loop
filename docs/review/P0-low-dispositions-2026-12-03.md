# P0 の再レビューの low・info の扱い（2026-12-03、AI レビュー（ADR-034））

[ADR-034](../adr/ADR-034-ai-review-for-p0.md) 条件 4 は、low・info の指摘を「修正するか、Issue の既知の制限に理由とともに記録する」ことを求める。
本書は、AI レビューの修正（AL-114〜AL-122）の再レビューで出た low・info の指摘を全件並べ、それぞれの扱いを記録する。
**本書は AI レビュー（ADR-034）の記録で、人間のレビューではない。** 指摘を出したのは、実装と別の新しい文脈のレビュー用エージェントである。
扱いの確認と、未対応の分の修正・記録も、AI のエージェント（調整役の指示を受けた作業用エージェント）が行った。

- 対象のコミット: 統合ブランチ `claude/eager-pascal-n4sy35` の `03500dc`。この作業のブランチは `claude/al-101-low-dispositions`。
- 対象の報告（作業環境に置いた報告。リポジトリには入れていない）:
  - 最初の再レビュー R1〜R5（R1: AL-114・115・116、R2: AL-117、R3: AL-118・119、R4: AL-120・121、R5: AL-122）
  - 2 回目以降の再レビュー: AL-114、AL-120、AL-121（2 回目・3 回目）、AL-122（2 回目・3 回目・4 回目）
- **除外**: AL-118 の指摘（R3-N1〜N5、AL-118 の 2 回目以降の再レビュー）は、別の作業で別のブランチで扱っているので本書に含めない。
- medium 以上の指摘は本書の対象外（どれも修正と再レビューで閉じた。各 Issue の再レビューの節を参照）。

## 扱いの区分
| 区分 | 意味 |
|---|---|
| FIXED | `03500dc` の時点で修正済み（修正の場所と回帰試験を示す） |
| RECORDED | `03500dc` の時点で、既知の制限などに理由とともに記録済み |
| 新規修正 | この作業で修正した（回帰試験を付けた。文書の古い記述の訂正を含む） |
| 新規記録 | この作業で、Issue の既知の制限に理由とともに記録した |
| 対象外（N/A） | 指摘ではなく「確かめて問題が無かった」記録 |

行番号は、FIXED・RECORDED は `03500dc`、新規修正・新規記録は本作業のコミットの時点のもの。

## 集計
| 区分 | 件数 |
|---|---|
| FIXED | 26 |
| RECORDED | 26 |
| 新規修正 | 6（コード 3 件: R1-N5・R2-N2・R2-N7、文書 3 件: R2-N5・R1-N7・AL-114 の N-6） |
| 新規記録 | 15 |
| 対象外（N/A） | 2 |
| 合計 | 75 |

1 件の指摘で扱いが分かれるもの（一部が記録済みで、残りをこの作業で記録した等）は、主な扱いで 1 回だけ数えた
（R3-N7 は RECORDED、R2-N8・AL-114 の N-5 は新規記録、R1-N7 は新規修正、FIXED＋RECORDED の行は FIXED）。
元の指摘（G2-F3 など）の low の残りで、再レビューの報告が「既知の制限に記録済み」と確かめたものも行に入れた。

## 1. 最初の再レビュー R1（AL-114・AL-115・AL-116）
| ID | Issue | 要旨 | 扱い | 根拠 |
|---|---|---|---|---|
| G2-F3（元の指摘の残り） | AL-114 | 確認と使用の間の TOCTOU | RECORDED | `docs/issues/AL-114.md:92-93` |
| R1-N4（low） | AL-116 | 素の sqlite3 接続（再帰トリガー無効）では、rowid を指定した REPLACE で 0007 のトリガーを迂回できる。docstring・証跡の主張が広すぎる | 新規記録 | `docs/issues/AL-116.md:58-66`（直さない理由: 製品の書き込みはすべて `make_engine` を通り、そこでは拒否される。素の接続で書ける者は既知の「DB ファイルを直接書ける者」と同じ範囲。直すにはスキーマ版の更新が要るので別 Issue）。受入基準の注 `AL-116.md:33`、証跡の注 `docs/evidence/AL-116-db-integrity.md:56-57`、脅威モデル TH14 |
| R1-N5（low） | AL-115 | 別名・`getattr` で付けた safety のモジュールは、モジュールごとの SKIP の検出から漏れる | 新規修正 | `tests/conftest.py` の `_declares_safety`（土台を問わず `.safety` の属性参照と文字列の定数 `"safety"` を safety とみなす）。回帰試験 `tests/unit/test_check_python_gate.py::test_gate_fails_on_module_skip_when_safety_is_aliased`（3 通り。修正前は 3 件とも失敗）。残り（文字列を組み立てる書き方）は `AL-115.md:60-61` に記録 |
| R1-N6（info） | AL-115 | 実 Docker の試験の検出がファイル名に依存 | 新規記録 | `docs/issues/AL-115.md:62-64` |
| R1-N7（info） | AL-115 | 「GitHub Actions での実行結果の確認」が未チェック。Bandit・Opengrep を有効にする条件が無い | 新規修正（文書）＋新規記録 | `gh run view` で run 47031152688・47038188243 の success と、後者の「5462 passed, 15 skipped」「safety tests: no skips」を確かめ、`AL-115.md:45-46` をチェックした。脅威モデル TH15 の「未確認」も直した。有効にする条件は `AL-115.md:52-56` |

## 2. 最初の再レビュー R2（AL-117）
| ID | Issue | 要旨 | 扱い | 根拠 |
|---|---|---|---|---|
| R2-N1（low） | AL-117 | docker を使えない起動で作業ディレクトリを先に消すと、そのコンテナは後の起動でも見つからない | 新規記録 | `docs/issues/AL-117.md:71-75`（理由: ソースの写しを残す危険とコンテナを見失う危険の二者択一で、写しを消す側を取った）。脅威モデル TH16・§7 |
| R2-N2（low） | AL-117 | 未来の時刻の生存の印の run は、その時刻まで倒されない | 新規修正 | `apps/api/src/aegis_api/runs.py` の `reap_orphans`（`now + LEASE_TTL` より未来の印は期限切れ。監査の `lease` は `future`）。回帰試験 `tests/integration/test_run_lifecycle.py::test_t24_future_lease_is_treated_as_expired`（修正前は失敗） |
| R2-N3（info） | AL-117 | 同じ利用者が `.lock` を消すと、生きている作業ディレクトリも消える | 新規記録 | `AL-117.md:76-78`（作業ディレクトリへの書き込み権限が要り、脅威の範囲外） |
| R2-N4（info） | AL-117 | マウント元を別の接頭辞で報告する実行環境ではコンテナが一致しない | 新規記録 | `AL-117.md:79-80`（対応環境は Linux と Docker Engine だけ、ADR-009） |
| R2-N5（low） | AL-117 | 古い記述（孤児清掃は serve の起動時だけ・queued も倒す・TH16「一部」） | 新規修正（文書）。脅威モデルは FIXED | AL-117 による変更の注を足した（元の文は残した）: `docs/adr/ADR-025-encrypted-backup-restore.md:72`、`docs/evidence/AL-039-scan-worker.md:28,68-69`、`docs/evidence/AL-070-encrypted-backup.md:93,145-146`、`docs/evidence/AL-008-run-machine.md:12-14,40`。TH16・§8.1 の G13 は `03500dc` で更新済み（`docs/security/threat-model.md:193,362`。§8 の G13 は履歴の表） |
| R2-N6（info） | AL-117 | 取消が比較交換で 3 回負けると、実行中でも 409「already finished」 | 新規記録 | `AL-117.md:81-82`（起きにくく、再送で効く。応答のコードを分けるのは API の契約の変更） |
| R2-N7（low） | AL-117 | 再検証の依存の導入（ホストの `uv`、600 秒）が残り時間に縮まらない | 新規修正 | `apps/api/src/aegis_api/test_deps.py` の `UvInstaller._timeout`（`containers.current_scope()` の残り時間まで縮め、尽きていれば起動せず `install_timeout`）。回帰試験 `tests/unit/test_test_deps.py::test_uv_installer_timeout_is_capped_by_run_remaining_time`（修正前は失敗） |
| R2-N8（low） | AL-117 | 再検証が書き込みロックを持つ間、印の更新・取消・ポリシーの保存が 5 秒で失敗する | 新規記録（一部 RECORDED） | `03500dc` で「再検証は 1 トランザクション」は `AL-117.md:50-51` に記録済み。印の更新への影響を `AL-117.md:66-70` に足した（fail-closed。直すのは AL-038 の範囲） |
| R2-N9（info） | AL-117 | 監視スレッドはポリシーの失効・取消では動いているコンテナを止めない | 新規記録 | `AL-117.md:83-84`（受入基準「次の検査器の前に止める」どおり） |
| G2-F7 の残り（low） | AL-117 | 再検証に取消の API が無い | RECORDED | `03500dc` の `AL-117.md:50-51` |
| G2-F9 の残り（low） | AL-117 | 再検証の run の時刻は開始時刻に固定 | RECORDED | `docs/evidence/AL-117-run-lifecycle.md:97` |
| G3-F5 の残り（low） | AL-117 | 作業ディレクトリをマウントしないコンテナは起動時の清掃の対象外 | RECORDED | `03500dc` の `AL-117.md:46-47`、脅威モデル TH16 |

## 3. 最初の再レビュー R3（AL-119 の分。AL-118 の R3-N1〜N5 は除外）
| ID | Issue | 要旨 | 扱い | 根拠 |
|---|---|---|---|---|
| R3-N6（low） | AL-119 | ループバックの中継が外部の有料 API へ転送する構成では、単価 0・`local` 扱いで金額の予算が減らない | 新規記録 | `docs/issues/AL-119.md:70-73`（転送先は AEGIS から見えない。運用者の構成の問題）。脅威モデル TH12 |
| R3-N7（info） | AL-119 | 呼び出し箇所の静的試験は名前で数える（`getattr`・別名・`partial` は見つけない） | RECORDED＋新規記録 | `03500dc` で G4-F13 として `AL-119.md:66-67` に記録済み。限界を明記した行を `AL-119.md:74-76` に足した |
| G4-F10 の残り（low） | AL-119 | 承認だけの別の操作は無い（API を 2 回呼べば画面を通らずに送れる） | RECORDED | `AL-119.md:63-64` |
| G4-F15 の残り（low） | AL-119 | CLI の送信先は実行ファイル・版・イメージを承認に含めない | RECORDED | `AL-119.md:62` |

## 4. 最初の再レビュー R4（AL-120・AL-121）
| ID | Issue | 要旨 | 扱い | 根拠 |
|---|---|---|---|---|
| R4-N3（low） | AL-120 | `testing/` の中のテストの名前でないファイルを受け付ける | RECORDED | `docs/issues/AL-120.md:104-105`（判定の固定テストは直下の `tests/` だけ。AL-086 の既存の試験を変えない） |
| R4-N4（low） | AL-120 | 影響の小さい拒否の漏れ・Unicode と末尾の点の変形 | FIXED | 許可の一覧（`packages/core/src/aegis_core/patching.py`）と `_fold`（`:391`）。試験 `tests/unit/test_patching_forbidden_allowlist.py::test_case_variants_are_rejected`（`:404`）・`test_nested_variants_are_rejected`・`test_separator_and_family_variants_are_rejected` |
| R4-N5（info） | AL-121 | Gitleaks のアダプターの細部（dict でない要素、桁の多い数、error での指摘の破棄） | FIXED＋RECORDED | `gitleaks.py` の `parse_error`・`[0-9]{1,19}`（AL-121 の 2 回目の再レビューで CLOSED）、試験 `tests/contract/test_al121_gitleaks_rereview.py`。指摘の破棄は `docs/issues/AL-121.md:248` に記録 |
| R4-N6（info） | AL-121 | 証跡の「safety マーカーなし」が古い | FIXED | `docs/evidence/AL-121-scanner-gaps.md:132-133`、`tests/integration/test_al121_gaps_docker.py:58`。受入基準「既存の固定試験の期待値の変更の承認」は調整役の手続きの項目 |
| R4-N7（info） | AL-120 | verify-run は判定の記録の直前に承認を確かめ直さない | 新規記録 | `AL-120.md:117-121`（書き込みロックで到達しなかった。公開は `record_publish` が確かめ直す。AL-038 で変えるときに足す） |
| R4-N8（info） | AL-120 | 承認の期限はポリシーの期限と同じで、時計の巻き戻しで延びる | 新規記録 | `AL-120.md:122-124` |
| G6-F2 の残り（low） | AL-121 | 読んだバイト数は合計だけで照合 | RECORDED | `AL-121.md:199-201` |
| G6-F9 の残り（low） | AL-121 | `TRIVY_DB_MIN_BYTES`（1 MiB）は実測していない控えめな値 | RECORDED | `AL-121.md:252-254` |

## 5. 最初の再レビュー R5（AL-122）
| ID | Issue | 要旨 | 扱い | 根拠 |
|---|---|---|---|---|
| R5-N2（low） | AL-122 | 対照の値が公開の定数 `1` | FIXED | `packages/adapters/src/aegis_adapters/active_tester.py:49,119`（実行ごとの乱数の 12 桁）。試験 `tests/integration/test_al122_n1_liveness.py`・`tests/unit/test_al122_control_summary_rules.py`。残り（数字の列だけを処理する修正後）は `AL-122.md:328-330` に記録 |
| R5-N3 / G3-F16 の残り（low） | AL-122 | `al091_confirm.py` のポリシーが固定の VALID、手引きの記述 | FIXED | `scripts/al091_confirm.py:404`（`_fixed_lab_policy`）、`docs/review/P0-review-guide.md:61-67`、試験 `tests/unit/test_al122_al091_lab_gate.py` |
| R5-N4（info） | AL-122 | `ephemeral_cleanup` が測る範囲は確認用コンテナだけ | RECORDED | `AL-122.md:342` |
| G3-F2 の残り（low） | AL-122 | 測定と送信の間の短い隙間 | RECORDED | `AL-122.md:341` |

## 6. AL-114 の 2 回目の再レビュー
| ID | 要旨 | 扱い | 根拠 |
|---|---|---|---|
| N-1（low） | 空のサブセクション（`[remote ""] promisor = true`）が設定の拒否一覧をすり抜ける | FIXED | `apps/api/src/aegis_api/registration.py:170`（`_unsafe_config_key`）。試験 `tests/integration/test_registration_rereview.py:328`（`test_registration_rejects_unsafe_config_in_empty_subsection`） |
| N-2（low） | ハードリンクの理由「tar は外へのハードリンクを作れない」が不正確 | FIXED（文書） | `docs/issues/AL-114.md:96-103` |
| N-3（info） | 正当なリポジトリの拒否。理由のキーを示さない | RECORDED | `AL-114.md:90-91` |
| N-4（info） | 使用直前の確認のたびに `.git` 全体を歩く | 新規記録 | `AL-114.md:113-115` |
| N-5（info） | 公開の監査理由が `invalid_sha`、`allowed_roots=None` の引数 | 新規記録（一部 RECORDED） | 設計の理由は `03500dc` の `AL-114.md:55-56,72`。既知の制限に `AL-114.md:116-118` を足した |
| N-6（info） | `GIT_NO_LAZY_FETCH` の版の書き方 | 新規修正（文書） | `03500dc` の `AL-114.md:73` に記録済みだった。既知の制限の「Git 2.44 以降の機能」を `AL-114.md:110` で直した（下限は実測していないと明記） |

## 7. AL-120 の 2 回目の再レビュー
| ID | 要旨 | 扱い | 根拠 |
|---|---|---|---|
| N1（low） | 規約で実行・読み込まれる名前（`toxfile.py`・直下の `tasks.py`・`docs/source/conf.py` 等）の漏れ | FIXED | `patching.py:136-142,421`。試験 `test_patching_forbidden_allowlist.py:712`（`test_rereview2_conventional_names_and_package_metadata_are_rejected`）と `:732` |
| N2（low） | `*.egg-info/entry_points.txt` で pytest のプラグインを足せる | FIXED | `patching.py:240`（`*.egg-info`・`*.dist-info`）。同じ試験 |
| N3（info） | `DocFileSuite` で読む `.md`・`.txt` の doctest | RECORDED | `AL-120.md:106-107` |
| N4（info） | 拡張ヘッダー・リンク・追加と削除（回避なし） | 対象外（N/A） | 回避が無かったことの記録。`index … 120000` は検証を通るが適用器が拒否する点は `AL-120.md:94-95` に記録 |
| N5（info） | 対応環境の外のファイルシステムの別名（`ı`・8.3 の短い名前） | RECORDED | `AL-120.md:94-95`（ADR-009 の対応環境の外）、似た文字は `:108` |

## 8. AL-121 の 2 回目・3 回目の再レビュー
| ID | 要旨 | 扱い | 根拠 |
|---|---|---|---|
| 2 回目 N2（low） | requirements.txt の行の区切り・符号化の宣言 | FIXED | `packages/adapters/src/aegis_adapters/trivy_deps.py:103`（`requirements_unverifiable`）。試験 `tests/contract/test_al121_trivy_rereview.py`（3 回目の再レビューで CLOSED） |
| 2 回目 N3（low） | 他の生態系（`pom.xml`・`packages.config`・`build.gradle` 等） | FIXED | `trivy.py` の `TRIVY_LOCKFILE_NAMES`・`_UNREAD_MANIFEST_NAMES`（`:573`）。既知の制限の誤った前提も直した（3 回目で CLOSED） |
| 2 回目 N4（low） | 推移的な依存 | RECORDED | `AL-121.md:210-213` |
| 2 回目 N5（info） | 入れ子の深い package-lock.json の `RecursionError` | FIXED | `trivy_deps.py:224,231` ほか。試験 `test_al121_trivy_rereview.py` |
| 2 回目 N6（low） | setup.py のおとり | FIXED | `trivy_deps.py:443`（`_simple_setup_call`）。試験 `test_al121_trivy_rereview.py` |
| 2 回目 N7（low） | uv.lock の到達可能性 | FIXED | `trivy_deps.py` の uv.lock の辿り（`:728` 付近）。実 Trivy の試験 `tests/contract/test_al121_trivy_rereview_docker.py` |
| 2 回目 N8（info） | Poetry 2 の混在 | RECORDED | `AL-121.md:225-227` |
| 2 回目 N9（info） | Gitleaks の端の形 | RECORDED | `AL-121.md:228-230` |
| 3 回目 R3-N1（low） | 別名の conda の環境ファイル | FIXED | `trivy.py:727`（`_CONDA_ENV_VARIANT`）。試験 `tests/contract/test_al121_trivy_r3.py` |
| 3 回目 R3-N2（low） | `pom.xml` の `<optional>true</optional>` | FIXED（付記は RECORDED） | `trivy_deps.pom_unverifiable`。試験 `test_al121_trivy_r3.py`。付記（plugin の依存・groupId の無い依存）は `AL-121.md:195-196` |
| 3 回目 R3-N3（low） | 他の生態系の定義だけのリポジトリ | FIXED | `trivy.py:573`（`_UNREAD_MANIFEST_NAMES`）。試験 `test_al121_trivy_r3.py` |
| 3 回目 R3-N4（low） | setup.py が実行時に `setup.cfg` を書く | RECORDED | `AL-121.md:190-191`（静的に読むので見分けられない。わざと作った場合だけ） |
| 3 回目 R3-N5（low） | `pom_unverifiable` の二乗の時間 | FIXED | 線形の手続きと 1 MiB の上限（`trivy_deps.py`）。試験 `test_al121_trivy_r3.py`（時間の試験 2 件） |
| 3 回目 R3-N6（info） | 単独の Rye の `requirements.lock` | RECORDED | `AL-121.md:192` |
| 3 回目 R3-N7（info） | pip の locale に依存する符号化 | RECORDED | `AL-121.md:193-194` |

## 9. AL-122 の 2 回目・3 回目・4 回目の再レビュー
| ID | 要旨 | 扱い | 根拠 |
|---|---|---|---|
| 2 回目 L1（low） | 固定のペイロードだけを防ぐ部分的な修正が PASS | RECORDED | `docs/issues/AL-122.md:305-307`、ADR-020 の決定 9.、脅威モデル TH24 |
| 2 回目 L2（low） | 429 が「入力を拒んだ」修正として認められる | FIXED | `packages/core/src/aegis_core/verification.py:301,305`（`INPUT_REJECTION_4XX`・`NON_INPUT_4XX`）。試験 `tests/unit/test_al122_target_probe_rules.py`・`tests/integration/test_al122_oracle_gaps.py` |
| 2 回目 L3（low） | XSS の判定の Content-Type の大文字小文字 | FIXED | `active_tester.py:234`（`_is_html`）。試験 `test_al122_oracle_gaps.py` |
| 2 回目 I1（info） | open-redirect の入口は Location の有無だけを比べる | RECORDED | `AL-122.md:333-334` |
| 2 回目 I2（info） | netns の要約の項目どうしの整合を確かめない | 新規記録 | `AL-122.md:345-347`（書き手は AEGIS の検査器だけ） |
| 2 回目 I3（info） | 要約の衝突（印の置き換え）・本文は先頭 1 MB だけ | 新規記録 | `AL-122.md:348-351` |
| 2 回目 I4（info） | 「対照の値 `1`」の古い記述 | FIXED | `docs/issues/AL-123.md:45`、`docs/evidence/AL-054-independent-review.md:233` の注、ADR-020 の注 |
| 3 回目 N-B（low） | command-injection・xxe の「悪用の後に 4xx」 | FIXED | `verification.py:324`（`ERROR_OBSERVED_CLASSES` に 3 クラスを追加）。試験 `tests/integration/test_al122_target_summary.py` |
| 3 回目 N-C（low） | 回数の制限が 200・400 を返す | FIXED（4 クラス）＋RECORDED（残り） | 4 クラスは要約の比較で unknown（`test_al122_target_summary.py`）。残りは `AL-122.md:313-316` |
| 3 回目 I-1（info） | 受入基準「双子（7 クラス）は PASS」の古い記述 | FIXED | `AL-122.md:268` の注 |
| 3 回目 I-2（info） | netns と同じプロセスの一致など（確かめて問題が無かったこと） | 対象外（N/A） | 指摘ではない |
| 4 回目 R4-1（low） | ssrf で取得を応答の後に遅らせる修正後が PASS | FIXED（残りは RECORDED） | `active_tester.py:79`（`SSRF_GRACE_SECONDS`）。試験 `tests/integration/test_al122_ssrf_delayed_fetch.py`。2 秒より後の取得は `AL-122.md:317-318` |
| 4 回目 R4-2（low） | N-C の記述の漏れ（ssrf）と言い過ぎ | FIXED（文書） | `AL-122.md:313-316`、ADR-020 の決定 12. |
| 4 回目 R4-3（info） | xxe では誤った修正だけが PASS になりうる | RECORDED | `AL-122.md:319-320`、ADR-020 の 4 回目の追記 |
| 4 回目 R4-4（info） | 二重引用符で囲むだけの command-injection の修正 | RECORDED | `AL-122.md:321` |
| 4 回目 R4-5（info） | おとりのあるラボでも ssrf の双子は unknown | RECORDED | `AL-122.md:322` |

## 10. この作業での変更
コード（どれも拒否・停止を増やす側。安全境界は緩めていない）:
- `apps/api/src/aegis_api/runs.py`: R2-N2（未来の印は期限切れ）
- `apps/api/src/aegis_api/test_deps.py`: R2-N7（依存の導入の時間切れを run の残り時間まで縮める）
- `tests/conftest.py`: R1-N5（safety の判定を広く取る。関門を強める変更）

試験（追加だけ。既存の試験の期待値は変えていない。どれも既存の safety のモジュールに入れた）:
- `tests/integration/test_run_lifecycle.py::test_t24_future_lease_is_treated_as_expired`
- `tests/unit/test_test_deps.py::test_uv_installer_timeout_is_capped_by_run_remaining_time`
- `tests/unit/test_check_python_gate.py::test_gate_fails_on_module_skip_when_safety_is_aliased`（3 通り）

修正前のコードに当てると、上の 5 件はすべて失敗した（コードの変更だけを戻して実行）。

実行した確認（この作業の環境、Docker あり、2026-12-03）:
- `scripts/check-python.sh` に関係する 12 ファイル（`test_run_lifecycle.py`・`test_run_lifecycle_docker.py`・`test_test_deps.py`・
  `test_check_python_gate.py`・`test_runs_api.py`・`test_verify_worker_deps.py`・`test_verify_worker_lifecycle.py`・
  `test_test_deps_container.py`・`test_components.py`・`test_docker_safety_marks.py`・`test_backup.py`・`test_verify_worker.py`）を渡して
  **236 passed**、「safety tests: no skips」。
- `ruff check .`・`ruff format --check .`・`mypy` はすべて終了コード 0。
- 全試験（ADR-034 条件 3）は、この作業では実行していない。

文書:
- 既知の制限・再レビューの節: `docs/issues/AL-114.md`・`AL-115.md`・`AL-116.md`・`AL-117.md`・`AL-119.md`・`AL-120.md`・`AL-122.md`
- 古い記述への注: `docs/adr/ADR-025-encrypted-backup-restore.md`、`docs/evidence/AL-008-run-machine.md`・`AL-039-scan-worker.md`・
  `AL-070-encrypted-backup.md`・`AL-116-db-integrity.md`
- 脅威モデル: `docs/security/threat-model.md`（TH12・TH14・TH15・TH16 の残余、§7 の再レビューの状態）

## 11. 決めていないこと（調整役・利用者の判断）
- R1-N4 をコードで直すか（トリガーに rowid を足す新しいマイグレーション。スキーマ版が上がり、古いバックアップの扱いが変わる）。
  本書では、製品の接続では拒否されることを理由に記録にとどめた。
- R2-N1 で、docker を使えない起動のときに作業ディレクトリ（ソースの写し）を残すか消すか。いまは消す側。
- R2-N8・R4-N7 は、再検証を短いトランザクションに分ける AL-038 の設計とあわせて扱う。
- 各 Issue の「修正の独立した再レビュー」のチェック欄と DONE の判断は、ADR-034 条件 3（Docker を含む全試験、safety の SKIP 0）と
  条件 5（依存順）を満たしてから調整役が行う。本書はその欄を変えていない（AL-115 の「GitHub Actions での実行結果の確認」だけ、
  `gh run view` で確かめた事実に基づいてチェックした）。
