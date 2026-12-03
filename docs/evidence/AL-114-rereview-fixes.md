# AL-114 再レビュー（2026-12-03、R1）の指摘への対応: `.git` の下のリンク・リポジトリの設定による取り込み・許可ルートから外したプロジェクトの AI 経路

- 日付: 2026-12-03
- Issue: [AL-114](../issues/AL-114.md)（FR01 NFR01 NFR12 / T01、TH07）。
- 指摘: 独立した再レビュー R1（ADR-034 条件 4）の R1-N1（high）・R1-N2（high）・R1-N3（medium）。
- ブランチ: `claude/al-114-rereview-fixes`（基点 `8bf62f8`。統合のコミット）。push・PR の作成はしていない。
- 安全境界は緩めていない。変更はどれも拒否を増やす側（登録・使用直前の拒否の追加、Git の転送方式・遅延取得の無効化、API の経路の拒否の追加）と、
  試験の追加だけ。**既存の試験は変えていない**（§5 で、指示どおりに広げると既存の試験の変更が要った 2 点と、その扱いを記録する）。
- データはすべて合成（実行時に tmp_path の下に作るリポジトリ）。ネットワークはループバック（127.0.0.1）の待ち受けだけ。

## 1. 指摘の再現（修正前、`8bf62f8`）

R1 の調査用スクリプト（`probe_reg.py`・`probe_promisor.py`・`probe_promisor_net.py`・`test_probe_removed_root.py`）を、`8bf62f8` を
展開した作業ツリーでそのまま動かした（`test_probe_removed_root.py` は `sys.path` の行だけ作業ツリーのパスに置き換えた）。

| 指摘 | 手順 | 修正前の結果 |
|---|---|---|
| R1-N1 | `objects/<2桁>` を外へのリンク・HEAD を外の SHA（A） | `ACCEPTED intact=True indirection=False SECRET_exported=True 'outside-root-content\n'` |
| R1-N1 | `objects/pack` を外の pack ディレクトリへのリンク（B） | `ACCEPTED ... SECRET_exported=True 'outside-root-content-packed\n'` |
| R1-N1 | 個別のパックファイルを外へのリンク（C） | `ACCEPTED ... SECRET_exported=True` |
| （参考） | `include.path` で外の設定から `core.worktree`（E） | `ACCEPTED`（書き出しはされない） |
| （参考） | パックファイルのハードリンク（F） | `ACCEPTED ... SECRET_exported=True`（§6 の既知の制限） |
| R1-N2 | promisor remote（外のパス）＋ `protocol.file.allow=always` | 登録は通り（`intact True indirection False`）、外の SHA の書き出しで `SECRET.txt` が出た |
| R1-N2 | promisor remote（ループバックの HTTP）＋ `protocol.http.allow=always` | 待ち受けが 1 件受けた: `GET /x.git/info/refs?service=git-upload-pack HTTP/1.1 ... User-Agent: git/2.43.0`（`resolve_commit` は 60 秒の時間切れ） |
| R1-N3 | 登録後に `allowed_roots` を別のディレクトリにする | 下書き 202、送信 202（`awaiting_approval`）、run の作成 202 |

## 2. 変更

| 指摘 | 場所 | 変更 |
|---|---|---|
| R1-N1 | `apps/api/src/aegis_api/registration.py` `_unsafe_tree` | `.git` の下をリンクを辿らずに（`os.scandir` と `stat(follow_symlinks=False)`）すべて歩く。シンボリックリンク（場所に依らず）、通常ファイルとディレクトリ以外（FIFO・ソケット・デバイス）、`.git` と別の `st_dev`（マウント）、読めないディレクトリのどれかがあれば `git_indirection` |
| R1-N1 | 同 `_static_problem` | 従来の間接参照のファイルの確認に加え、`.git` とルートの `st_dev` の一致、`_unsafe_tree`、`_unsafe_config` を、Git に対象を読ませる前に行う。旧 `_NO_LINK_ENTRIES`（決まった要素だけのリンクの確認）は `_unsafe_tree` に置き換えた（範囲は広がった） |
| R1-N1/N2 | 同 `git_dir_problem`・`git_indirection`・`verify_target`・`registered_root_intact` | 登録時は `_static_problem` → `show_toplevel` → `--git-dir`・`--git-common-dir` の一致（従来の順の前に静的な検査を足した）。使用直前は `registered_root_intact` → `git_indirection` → `git_dir_problem`（すべて） |
| R1-N2 | 同 `_unsafe_config`・`_unsafe_config_key`、`RegistrationError.UNSAFE_GIT_CONFIG` | `.git/config`・`.git/config.worktree` を読み、拒否するキーがあれば `unsafe_git_config`。読めない設定も拒否。一覧は [AL-114 の再レビューへの対応](../issues/AL-114.md#再レビュー2026-12-03の指摘への対応) |
| R1-N2 | `apps/api/src/aegis_api/gitsafe.py` | `_PROTOCOL_OVERRIDES`（`KNOWN_PROTOCOLS` = file・git・ssh・http・https・ftp・ftps・ext・fd・testgit の `-c protocol.<名前>.allow=never`）。`_FETCH_ENV`（`GIT_NO_LAZY_FETCH=1`・`GIT_ALLOW_PROTOCOL=-`・`GIT_PROTOCOL_FROM_USER=0`）。`GIT_NO_REPLACE_OBJECTS=1`。`config_entries`（`config --no-includes --null --list --file <絶対パス>` の固定の形だけを `run_git` が許す。`_is_config_list`） |
| 文書 | `packages/core/src/aegis_core/components.py`（`git_reader` の purpose） | 設定ファイルの一覧を読むこと・転送方式と遅延取得の無効を追記（呼び出し箇所の台帳は変えていない。`subprocess.run` は `run_git` の 1 か所のまま）。`tests/unit/test_components.py` 55 passed |
| R1-N3 | `apps/api/src/aegis_api/routes/repairs.py` `_require_policy` | 必須の引数 `allowed_roots` を足し、`registered_root_intact` が偽なら `target_path_changed` で 403。下書き（`request_repair`。拒否を `repair.draft` の監査に残す）・送信（`send_repair`。従来どおり `repair.send` の監査）・承認（`approve_repair`）・手入力の検証（`verify_repair`、試験専用）。公開（`publish_repair`）は `allowed_roots=None` で、従来どおり `_actual_head` が確かめる |
| R1-N3 | `apps/api/src/aegis_api/routes/runs.py` `start_run` | `target_path_changed` で 403 と `run.create` の監査（ワーカーの手前。ワーカーの判定は残す） |
| R1-N3 | `apps/api/src/aegis_api/routes/policy.py` `preflight` | 同じ理由を `reasons` に足し、`allowed=false`・`run.preflight` の監査は denied |

### gitsafe の 3 つの層を選んだ根拠（この環境の Git 2.43.0 で実測）
合成のリポジトリ（promisor remote を外のパスに、`protocol.file.allow=always`）で、外の SHA に `git cat-file -t` を実行した:
- `-c protocol.allow=never` だけ（修正前）: `commit`（取り込んだ）
- `-c protocol.allow=never -c protocol.file.allow=never`: `fatal: transport 'file' not allowed`（rc=128）
- `GIT_ALLOW_PROTOCOL=`（空）・`GIT_ALLOW_PROTOCOL=aegis-none/`: `fatal: transport 'file' not allowed`（rc=128。設定より優先）
- `GIT_NO_LAZY_FETCH=1`: `warning: lazy fetching disabled; some objects may not be available`（rc=128）。この Git は 2.43.0 だが、
  ディストリビューションのセキュリティ修正でこの環境変数を取り込んでいる（R1 の報告の「2.43 には無い」は、この環境では当たらなかった）。
- 遅延取得の子プロセス（`git fetch`）は環境変数と `-c`（`GIT_CONFIG_PARAMETERS`）を引き継ぐので、どの層もそこで効く。

## 3. 試験（先に書き、修正前に失敗することを確認）

新しいファイル `tests/integration/test_registration_rereview.py`（`pytestmark = pytest.mark.safety`、Docker は使わない）。

| 試験 | 件数 | `8bf62f8` | 修正後 |
|---|---|---|---|
| `test_registration_rejects_any_link_under_git_dir`（loose_dir_links・pack_dir_link・pack_file_links・loose_object_link・ref_file_link・unrelated_link・fifo） | 7 | 7 失敗 | 7 合格 |
| `test_link_added_after_registration_breaks_intact`（同 7 種を登録後に置き換え） | 7 | 7 失敗 | 7 合格 |
| `test_r1_n1_probe_scenarios_never_export_outside_content`（R1 の A・B・C） | 1 | 失敗（`DID NOT RAISE RegistrationRejected`） | 合格 |
| `test_dot_git_reached_through_symlinked_parent_rejected` | 1 | 合格（対照: 従来から拒否） | 合格 |
| `test_plain_and_packed_repos_still_register` | 1 | 合格（対照） | 合格 |
| `test_registration_rejects_unsafe_config`（21 種） | 21 | 21 失敗（`UNSAFE_GIT_CONFIG` が無い／登録が通る） | 21 合格 |
| `test_registration_rejects_unsafe_config_worktree` | 1 | 失敗 | 合格 |
| `test_registration_rejects_unparsable_config` | 1 | 合格（Git が失敗して `not_git_root`） | 合格（`unsafe_git_config`） |
| `test_common_local_config_still_registers` | 1 | 合格（対照） | 合格 |
| `test_r1_n2_probe_promisor_registration_rejected` | 1 | 失敗 | 合格 |
| `test_gitsafe_never_lazy_fetches_outside_content[protocol.file.allow]` | 1 | 失敗（`DID NOT RAISE`＝外の内容を書き出した） | 合格 |
| 同 `[protocol.allow]` | 1 | 合格（対照: 同じキーなら -c が優先） | 合格 |
| `test_gitsafe_opens_no_connection_for_promisor_remote[protocol.http.allow]` | 1 | 失敗（`assert 4 == 0`＝ループバックへ 4 回接続） | 合格（0 回） |
| 同 `[protocol.allow]` | 1 | 合格（対照） | 合格 |
| `test_each_gitsafe_layer_alone_blocks_lazy_fetch`（overrides・no_lazy_fetch・allow_protocol） | 3 | 3 失敗（層が無い） | 3 合格 |
| `test_gitsafe_disables_every_known_protocol_and_lazy_fetch` | 1 | 失敗 | 合格 |
| `test_config_read_is_not_a_general_git_config` | 1 | 合格（`config` は全く許されていなかった） | 合格 |
| `test_run_for_absent_commit_fails_closed`（`POST /runs` の任意の SHA） | 1 | 合格（`failed`・`snapshot_failed`） | 合格 |
| `test_worker_blocks_promisor_config_added_after_registration` | 1 | 失敗（`'completed' == 'blocked'`＝外の内容を検査した） | 合格（blocked・接続 0・`SECRET.txt` 無し・POST /runs は 403） |
| `test_ai_draft_denied_after_root_removed` | 1 | 失敗（202） | 合格（403・`repair.draft` の監査） |
| `test_ai_send_denied_after_root_removed` | 1 | 失敗（202 `awaiting_approval`） | 合格（403・`repair.send` の監査・ModelRun 0） |
| `test_approve_denied_after_root_removed` | 1 | 失敗（200 `approved`） | 合格（403・状態は `awaiting_approval` のまま） |
| `test_manual_verify_and_publish_denied_after_root_removed` | 1 | 失敗（手入力の検証が 422 `not_approved`。状態の確認で止まっていた） | 合格（検証 403、公開 422 `invalid_sha`・監査） |
| `test_run_create_denied_after_root_removed` | 1 | 失敗（202 queued） | 合格（403・`run.create` の監査） |
| `test_preflight_denied_after_root_removed` | 1 | 失敗 | 合格（`allowed=false`・監査） |
| 合計 | 59 | **51 失敗・8 合格**（合格はすべて対照） | **59 合格** |

修正前の実行: `git worktree add --detach <一時ディレクトリ>/base 8bf62f8` の作業ツリーに新しい試験のファイルだけを複写し、
`uv run pytest tests/integration/test_registration_rereview.py -q -p no:cacheprovider -rA`。
`test_each_gitsafe_layer_alone_blocks_lazy_fetch` の 3 件は、修正前は属性が無いことによる失敗（`_PROTOCOL_OVERRIDES`・`NO_PROTOCOLS`）で、
振る舞いの失敗は `test_gitsafe_never_lazy_fetches_outside_content[protocol.file.allow]` と `..._opens_no_connection_...[protocol.http.allow]` が示す。

### 修正後の R1 の調査用スクリプト
```
A_objects_xx_symlink_detached_HEAD: REJECTED (git_indirection)
B_objects_pack_symlink: REJECTED (git_indirection)
C_pack_file_symlinks: REJECTED (git_indirection)
D_refs_heads_and_pack_symlink: REJECTED (git_indirection)
E_include_path_core_worktree: REJECTED (unsafe_git_config)
F_pack_file_hardlinks: ACCEPTED ... SECRET_exported=True      ← §6 の既知の制限（ハードリンク）
file_allow_always REJECTED unsafe_git_config
no_protocol_override REJECTED unsafe_git_config
resolve_commit failed as expected: git rev-parse failed (exit 128)
connections received by loopback listener: 0
draft after root removed: 403 {"code":"not_allowed","message":"not permitted by policy: target_path_changed",...}
run create after root removed: 403 {"code":"not_allowed","message":"run not permitted: target_path_changed",...}
```
（`test_probe_removed_root.py` は下書きが 403 になったので、送信の段は実行されない。）

### 再現の手順
```
uv sync
uv run pytest tests/integration/test_registration_rereview.py -q -p no:cacheprovider -rA
# 修正前と比べる
git worktree add --detach /tmp/al114-base 8bf62f8
cp tests/integration/test_registration_rereview.py /tmp/al114-base/tests/integration/
(cd /tmp/al114-base && uv run pytest tests/integration/test_registration_rereview.py -q -p no:cacheprovider -rA)
```

## 4. 対象の読み取り・操作の経路の監査（R1-N3）

`root_ref`・`export_snapshot`・`resolve_commit`・`run_git`・`tree_paths`・`Path(project.root_ref)` を製品のコード（`apps`・`packages`・`worker`）で
検索した。プロジェクトのソースを読む、またはプロジェクトに対して操作する経路と、使用直前の確認:

| 経路 | 確認 |
|---|---|
| `POST /projects`（`routes/projects.py` → `verify_target`） | 登録時の検査（R1-N1・N2 を含む） |
| `POST /projects/{id}/runs`（`routes/runs.py` `start_run`） | **今回追加**: `registered_root_intact` |
| `POST /projects/{id}/preflight`（`routes/policy.py`） | **今回追加**: `registered_root_intact` |
| 検査のワーカー（`scan_worker._context`。`execute_run`・`process_queued`・CLI の `worker`。検査器ごとの停止条件 `_stop_check` も同じ） → `export_snapshot` | 既存（AL-114）: `registered_root_intact` |
| 修正の検証（`POST /repairs/{id}/verify-run` → `verify_worker.run_repair_verification` → `export_snapshot`・`create_run`） | 既存: `registered_root_intact` |
| SARIF の取り込み（`POST /projects/{id}/imports` と `import_internal_sarif` → `import_gate` → `resolve_commit`・`tree_paths`） | 既存: `registered_root_intact` |
| 公開（`POST /repairs/{id}/publish` → `_actual_head` → `resolve_commit(HEAD)`） | 既存: `registered_root_intact`（外れていれば `invalid_sha`） |
| AI の下書き・送信（`POST /findings/{id}/repairs`・`POST /repairs/{id}/send`） | **今回追加**: `_require_policy` → `registered_root_intact` |
| 差分の承認（`POST /repairs/{id}/approve`）・手入力の検証（`POST /repairs/{id}/verify`、製品では 404） | **今回追加**: 同上 |
| `codemap_diff.changed_python_lines`（gitsafe で読む） | 製品のコードからの呼び出し無し（試験だけ）。対象外 |
| 定期実行（スケジュール） | run を作るだけ。実行はワーカーの判定を通る |
| 指摘・レポート・監査・修正の一覧などの読み取り API | DB だけを読む（対象のソースを読まない） |

## 5. 指示から外した点（既存の試験を変えないため）

1. **`core.fsmonitor`・`core.hooksPath`・`core.sshCommand`（と `core.pager`・`core.editor`）を登録時に拒否しない**。指示ではこれらも拒否の対象
   だったが、既存の TH07 の試験 `tests/integration/test_projects.py::test_malicious_repo_config_is_not_executed`（160-180 行）が、これらと
   フックを持つリポジトリについて `assert r.status_code == 201` と「何も実行されない」を固定している。拒否にすると 422 になり、既存の試験の
   変更が要る（強める変更ではあるが、指示「既存の試験を変える必要があれば止めて報告する」に従い、変えていない）。これらは従来どおり gitsafe の
   `-c core.fsmonitor=false`・`core.hooksPath=/dev/null`・`core.sshCommand=false`、`--no-pager`・`GIT_PAGER=cat` で無効になり、
   gitsafe の読み取りのコマンドはエディタを起動しない。R1-N2 の取り込み・接続の経路は、この 5 つのキーに依らずに止まる。
   拒否に広げるかどうかは調整役の判断に残す（広げるなら、その試験の 201 を 422 に変える）。
2. **公開の経路では `_require_policy` でルートを確かめない**（`allowed_roots=None`）。既存の
   `tests/integration/test_redteam_api.py::test_swapped_root_blocks_publish`（814-822 行）が、ルートのすり替えで公開が `422`・`invalid_sha`
   になることを固定している。公開は従来から `_actual_head` が `registered_root_intact(project.root_ref, allowed_roots)` を確かめ、外れていれば
   実 HEAD を空として拒否・監査する（許可ルートから外した場合も同じ。新しい試験 `test_manual_verify_and_publish_denied_after_root_removed` で確認）。
   拒否されることは変わらず、応答のコードだけが他の経路（403 `target_path_changed`）と違う。

## 6. 既知の制限
[AL-114 の既知の制限](../issues/AL-114.md#既知の制限) を参照。要点:
- **ハードリンク（low）**: 外のリポジトリのパックファイルへのハードリンクは拒否しない（probe の F は修正後も通る）。`git clone` がローカルの複製で
  既定でハードリンクを使うため、`st_nlink > 1` の拒否は正当なリポジトリを拒否する。ハードリンクは同じファイルシステムで元のファイルを読める者
  だけが作れ（`fs.protected_hardlinks=1` では所有者か読み書きできる者）、許可ルートの中へ複製するのと同じ能力しか与えない。GNU tar は
  アーカイブの外へのハードリンクを作らないが、Python 3.13 の `tarfile` は既定のまま作れる（再々レビュー N-2。成立にはオブジェクトのパスを前もって知る必要がある）。よって low と判断した。
- 検査と Git の実行の間の TOCTOU（G2-F3、low）。同じファイルシステムの bind mount（root の権限が要る）は検出できない。
- 設定の拒否は denylist。主な防御は gitsafe の 3 つの層。

## 7. 実行した確認（このコンテナ、Python 3.13.18、Git 2.43.0、Docker 29.9.3）
- `uv run ruff check .`: All checks passed
- `uv run ruff format --check .`: 688 files already formatted
- `uv run mypy`: Success: no issues found in 130 source files
- `uv run pytest tests/integration/test_registration_rereview.py -q -p no:cacheprovider -rA`: 59 passed（修正前 `8bf62f8` では 51 failed・8 passed）
- Docker を使わない関係する試験と単体試験（`-q -p no:cacheprovider -rs`）: **4554 passed、SKIP 0、失敗 0**（641 秒）。
  対象: `tests/integration` のうち登録・スナップショット・検査のワーカー・修正（下書き・送信・承認・検証・公開）・取り込み・SARIF・プロジェクト・
  run・ポリシー・拒否の監査・経路の認可・赤チーム・AI 送信・AL-121/122 などの 49 ファイル（`test_registration_git_indirection.py`・
  `test_registration_rereview.py`・`test_snapshot*.py`・`test_scan_worker*.py`・`test_repairs_send.py`・`test_repair_approve.py`・`test_publish_api.py`・
  `test_redteam_api.py`・`test_projects.py`・`test_sarif_import_api.py`・`test_verify_worker*.py`・`test_denied_run_audit.py`・`test_route_auth_inventory.py` ほか）、
  `tests/security/test_codemap_untrusted.py`、`tests/unit` すべて。
  途中の版（§5 の 2 点を直す前）では `test_projects.py::test_malicious_repo_config_is_not_executed` と
  `test_redteam_api.py::test_swapped_root_blocks_publish` が失敗した。§5 のとおり製品の側を既存の試験に合わせ、試験は変えていない。
- 関係する実 Docker の試験（safety）: `tests/integration/test_semgrep_docker.py::test_scan_succeeds_under_strict_umask`（gitsafe の書き出し → 実 Semgrep）と
  `tests/integration/test_external_finding_e2e.py`（登録 → 検査 → 取り込みの一連）: 4 passed、SKIP 0。
- Docker の全試験（`scripts/check-python.sh`）は実行していない（他の作業が Docker の全試験を同時に動かしているため）。ADR-034 条件 3 の確認は調整役が行う。
