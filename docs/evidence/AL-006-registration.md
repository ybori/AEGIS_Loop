# AL-006 プロジェクト登録の記録

- 実施日: 2026-11-30 / 環境: linux/amd64, Python 3.13.18, git 2.43
- 実装: `apps/api/src/aegis_api/`（registration, gitsafe, pagination, routes/projects）、マイグレーション 0003

## 方式（FR01）
- 入力はローカル絶対パスのみ。URL（scheme://・scp 形式）・相対パス・制御文字を拒否。
- シンボリックリンクを realpath で解決した実パスで、許可ルート配下かを `os.path.commonpath` で判定。
- Git リポジトリ最上位（実ディレクトリに `.git` ディレクトリを持ち、rev-parse --show-toplevel が一致）のみ。
  gitfile（worktree/submodule）・bare・サブディレクトリ・コミット無しは拒否。
- 登録時に HEAD のコミット SHA、所有確認時刻、表示用パスを保存。
- 対象リポジトリは未信頼。読み取りの git 呼び出し（gitsafe）は rev-parse/cat-file/ls-tree のみに限定し、
  GIT_CONFIG_NOSYSTEM / GIT_CONFIG_GLOBAL=/dev/null / 空 HOME / hooksPath=/dev/null / fsmonitor=false /
  protocol.allow=never / sshCommand=false を強制。シェルを介さず引数配列・タイムアウト付き。

## 受入基準と試験（tests/integration/test_projects.py、全件 safety、21 件 PASS）
| 受入基準 / T01 | 試験 | 結果 |
|---|---|---|
| 許可ルート内を登録し SHA・所有確認を保存 | test_register_inside_allowed_root | PASS |
| ルート外・`..`・リンクでルート外・相対・URL・scp・制御文字・不在・非git・サブdir・gitfile・空repo を拒否し監査 | test_t01_rejected（12 パラメータ） | PASS |
| ルート内を指すリンクは実パスに正規化 | test_symlink_into_allowed_root_is_normalized | PASS |
| 許可ルート未設定は全拒否 | test_no_allowed_roots_denies_everything | PASS |
| 所有確認なしは拒否 | test_owner_attestation_required | PASS |
| 重複登録は 409 | test_duplicate_registration_conflicts | PASS |
| 悪意ある repo 設定/フックが登録中に実行されない（TH07） | test_malicious_repo_config_is_not_executed | PASS |
| 未認証・CSRF なしは拒否 | test_register_requires_auth_and_csrf | PASS |
| 一覧の limit/cursor 境界 | test_list_pagination_and_bounds | PASS |

全体: `scripts/check-python.sh` 162 passed、safety SKIP なし。ruff / mypy strict 成功。

## 既知制限
- MVP は 1 プロジェクト 1 ルート。worktree・submodule・bare は未対応（拒否）。
- 所有確認は利用者の自己申告（チェックボックス）。外部の所有検証は MVP 外。
- gitsafe は読み取り専用サブコマンドのみ許可。将来の動的検査用スナップショット作成は AL-009/011 で別途隔離して行う。
