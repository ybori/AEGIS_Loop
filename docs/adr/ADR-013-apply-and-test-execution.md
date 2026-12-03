# ADR-013 差分の隔離適用と固定テストの実行境界

- 状態: 修正つきで採用（2026-12-03、ADR-034 の AI レビュー）
- 日付: 2026-11-30
- 関連: AL-020, AL-021, AL-038, FR10, FR11, NFR01, NFR02, ADR-005, ADR-009, AL-030(F3)

## 背景
承認済み差分を実際に当てて再検証するワーカーが未実装だった（AL-030 で指摘）。固定テストの実行は
対象コードの実行を伴い、ADR-005「隔離を保証できない場合は静的検査のみ」と緊張関係にある。

## 決定
1. **対象リポジトリに書き込まない。** 承認時のコミット（base_sha）を作業ディレクトリへ書き出し
   （gitsafe の ls-tree / cat-file のみ。フィルター・フック・checkout を使わない）、そのコピーに当てる。
   シンボリックリンク・submodule は書き出さず記録する。
2. **差分は自前の厳密な適用器で当てる。** `git apply` は使わない。文脈行が一致しなければ失敗。
   適用前に validate_patch（禁止パス・ヘッダー整合・サイズ）と承認済み patch_digest の一致を確認。
3. **元（base）と候補（base+差分）を別ディレクトリ・別 run で検査**し、AL-021 の verify() で判定。
4. **固定テストの実行は既定で行わない（結果は unknown → verified にならない）。** 次を全て満たす
   ときだけ実行する:
   - 静的コンテナ境界の実測が VERIFIED（AL-009 のマーカー方式プローブ）
   - 利用者が設定 `accept_container_test_boundary = true` で明示的に受け入れている
   - 実行は使い捨てコンテナ（network none、read-only、tmpfs、cap-drop ALL、no-new-privileges、
     非 root、pids/メモリ/CPU 上限、時間上限）で、スナップショットのコピーを読み取り専用で渡す
   - MVP は標準ライブラリの `python -m unittest` のみ対応（ネットワーク無しで依存を入れられないため）。
     それ以外のテスト基盤は unknown。
5. **固定テストマニフェスト** = スナップショット内の tests/ 配下ファイルの (パス, sha256) 一覧の
   ダイジェスト。元と候補で一致しなければ verify() が manifest_mismatch で fail。
6. 承認済み差分の本文は成果物（artifacts/patches/<sha256>.diff）として保存し、適用時に
   patch_digest と照合する。

## 残リスク
- コンテナは VM ではない（TH17）。テスト実行を受け入れることは、対象コードを共有カーネル上で
  実行するリスクの受容を意味する。既定は無効で、受け入れは利用者の明示判断（監査に記録）。
- unittest 以外のテスト基盤は MVP 非対応（unknown 扱いで安全側）。

## 決定（2026-12-03、ADR-034 の AI レビュー。人間のレビューではない）
P0 の AI レビュー（[記録](../review/P0-ai-review-2026-12-03.md) §3、[ADR-034](ADR-034-ai-review-for-p0.md) 条件 7）の推奨に従い、次の修正をつけて採用する。番号つきの項目は規範（守るべき決まり）で、元の決定と食い違う所はこちらが優先する。各項目に、2026-12-03 にコードで確かめた状態と、直す Issue を書く。

1. **受け入れ設定は 2 つ（ADR-028）**: 決定 4 の `accept_container_test_boundary = true` を、`accept_static_container_boundary`（静的境界の
   受け入れ）と `accept_target_test_execution`（対象のテスト実行の受け入れ）の両方に置き換える。境界の実測が VERIFIED であることも引き続き要る。
   旧キーは静的境界の別名としてだけ読み、テスト実行の受け入れにはならない。
   - 状態: 満たしている（`apps/api/src/aegis_api/settings.py`、`test_runner.select_test_runner`、AL-075）。
2. **`python -I -B` で動かす**: テストの実行は隔離モード（`-I`）と `.pyc` を書かない（`-B`）で行い、対象のファイルが標準ライブラリを
   差し替えられないようにする（AL-057）。
   - 状態: 満たしている（`test_runner._PYTHON_FLAGS = ("-I", "-B")`）。
3. **残るリスクに足す**: テストは対象のコードと同じプロセスで動くため、実行スクリプトに合わせた偽装（スタックから合言葉を読む等）は
   原理的に防げない（ADR-026）。このため、外部の指摘を同じプロセスの再現テストだけで verified にしない（ADR-020 の 2026-12-02 の改定、AL-072）。
   - 状態: 満たしている（`packages/core/src/aegis_core/verification.py` の `repro_only_in_process`）。ホスト判定の再現テスト（AL-073）の扱いは
     ADR-020 の決定の条件 2（AL-122）。
4. **承認とポリシーの結び付け**: 承認したときのポリシーのダイジェストと期限を記録し、適用・検証・公開の前に、今のポリシーと違う・期限切れなら
   409 `approval_stale` で止める（AL-120）。
   - 状態: 満たしている（`apps/api/src/aegis_api/repairs.py` の `require_patch_approval`、`tests/integration/test_approval_invalidation.py`）。
     AL-120 は統合済みで、再レビュー待ち。

採否の判断はレビュー用エージェントの推奨を AI が記録したもので、人間のレビューではない（ADR-034 条件 6）。修正の Issue が統合された後も、別の新しい文脈のエージェントの再レビュー（ADR-034 条件 4）が済むまで、その項目を「満たした」とは確定しない。
