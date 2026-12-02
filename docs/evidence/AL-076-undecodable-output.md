# AL-076 対象の出力が UTF-8 として読めないときの検査不能化の記録

- 実施日: 2026-12-02 / 優先度: P1 / 要件: FR11 NFR12 / テスト: T11 T03
- 起点: 利用者からの指摘（`ContainerUnittestRunner._invoke` が `UnicodeDecodeError` を捕まえない）
- ベース: `main` 相当（ba9b7db）/ ブランチ: `claude/elegant-hypatia-ssmeuv`（作業環境で指定されたブランチ）
- 範囲外: `run_container` 自体の復号方式の変更（`errors="replace"` 等）。読めない出力を置換文字で読み進めると、
  パスや合言葉の照合が黙って変わりうるため、呼び出し側で検査不能に倒す方針にした（`run_container` の
  「`subprocess.run(text=True)` と同じ結果を返す」という約束は変えない）。

## 原因
`subprocess.run(..., capture_output=True, text=True)` はプロセス終了後に stdout / stderr を UTF-8（ロケール既定）で
復号し、読めないバイトがあると `UnicodeDecodeError` を送出する。手元で確認した:
`subprocess.run(['printf', '\\377'], capture_output=True, text=True)` → `UnicodeDecodeError`。
固定テスト・再現テストは対象リポジトリのコードなので、対象が出力を自由に決められる。

## 変更
| 箇所 | 以前 | 以後 | 出力を対象が決められるか |
|---|---|---|---|
| `apps/api/src/aegis_api/test_runner.py` `ContainerUnittestRunner._invoke` | `(TimeoutExpired, OSError)` のみ。`ValueError` は `run()` / `run_repro()` → `run_repair_verification` へ漏れる | `ValueError` も捕まえて `None`（→ UNKNOWN） | はい（対象のテストコード） |
| 同 `run_host_repro`（AL-073） | 以前から `(OSError, ValueError)` | 変更なし（回帰試験を追加） | はい |
| `packages/adapters/src/aegis_adapters/bandit.py` `scan` | `(OSError, SubprocessError)` | `ValueError` を追加 → ERROR `runner_failed` | 一部（対象のファイル名などが出力に入りうる） |
| `packages/adapters/src/aegis_adapters/semgrep.py` `_analyze_wrappers` / `scan` | 同上 | `ValueError` を追加 → 前処理は PARTIAL の注記、本体は ERROR `runner_failed` | 一部 |
| `packages/adapters/src/aegis_adapters/opengrep.py` `scan` | 同上 | `ValueError` を追加 → ERROR `runner_failed` | 一部 |
| `packages/adapters/src/aegis_adapters/gitleaks.py` `scan` | `TimeoutExpired`・`OSError` のみ | `ValueError` → ERROR `undecodable_output` | 一部 |
| `packages/adapters/src/aegis_adapters/codemap/runner.py` `run_codemap` | `(OSError, SubprocessError)` | `ValueError` を追加 → 地図なし・不完全 | 一部 |
| `apps/api/src/aegis_api/boundary_check.py` `_probe` / `DockerLabRunner.probe` | `TimeoutExpired` のみ | `ValueError` → 不合格（`probe output undecodable`） | ラボのプローブは対象の netns で動く |
| `packages/adapters/src/aegis_adapters/containers.py` `stop_container` | `(OSError, SubprocessError)` | `ValueError` を追加 → `docker_error:UnicodeDecodeError` を返す | いいえ（docker CLI の出力）。停止処理が元の例外を置き換えないよう念のため |

いずれも「捕まえる例外を増やした」だけで、合格・SUCCESS になる経路は増やしていない。

## 見直したが変更しなかった箇所
- `packages/adapters/src/aegis_adapters/trivy.py` `TrivyScanner.scan`: もともと例外を捕まえず、呼び出し側
  （`scan_worker._scan_all`・`verify_worker` の片側検査）の `except Exception` が ERROR `scanner_exception` にしている。
  既存の扱いを変えないため手を入れていない（例外は漏れない）。`fetch_db` は管理工程（対象の出力を読まない）。
- `apps/api/src/aegis_api/test_deps.py` `install_into`（uv）: `DependencyUnittestRunner.prepare` の `except Exception` が
  `installer_exception`（検査不能）にしている。
- `apps/api/src/aegis_api/gitsafe.py` `run_git`: `text=True` を使わずバイト列で受けている。
- `apps/api/src/aegis_api/active_netns.py`: `Popen` でバイト列を受けている。
- `boundary_check.py` の `docker_host_ips`・`_require_local_image`・ラボの起動と `rm -f`: docker CLI 自身の出力のみ
  （対象は決められない）。

## 試験
新規: `tests/unit/test_undecodable_output.py`（safety 12 件、実コンテナ 2 件）
- `run_container` を `UnicodeDecodeError` を送出するものに差し替え、`run()` / `run_repro()` が UNKNOWN、件数が記録されない
- `run_host_repro` も UNKNOWN（AL-073 の回帰確認）
- 実際の subprocess の復号失敗: `run` で `\377\376` を出して 0 で終わる偽の docker（シェルスクリプト）で、
  `run_container` が `UnicodeDecodeError` を送出すること、`run` / `run_repro` / `run_host_repro` が UNKNOWN になること
- 停止処理: 読めない出力の docker でも `stop_container` が例外にせず理由を返す
- 検査器: Bandit・Opengrep・Semgrep（前処理あり／なし）・Gitleaks が ERROR・観測 0 件、コードの地図が不完全
- 境界: 静的プローブが FAILED、ラボのプローブが不合格
- 実コンテナ（docker と固定イメージがあるときだけ）: 固定テスト・再現テストが stdout / stderr に `b"\xff"` を書くと UNKNOWN

修正前のソースで新規試験を実行すると 11 件失敗・1 件合格（AL-073 の回帰確認のみ合格）。修正後はすべて合格。

実行結果（この作業環境、2026-12-02）:
- `uv run ruff check .` → All checks passed
- `uv run ruff format --check .` → 494 files already formatted
- `uv run mypy` → no issues found in 120 source files
- `scripts/check-python.sh -q -rs` → 2687 passed, 113 skipped、`safety tests: no skips`

## 既知制限
- この作業環境では Docker デーモンに接続できず、実コンテナの試験 2 件（`test_container_test_writing_invalid_utf8_is_unknown`）は
  SKIP（safety マーカーなし）。実コンテナでの確認は未実施。復号失敗そのものは偽の docker を使った試験で実際の subprocess を
  通して確認している。
- 検査不能になった理由（復号失敗）は `_invoke` では区別して記録していない（時間切れ・起動失敗と同じく UNKNOWN）。
