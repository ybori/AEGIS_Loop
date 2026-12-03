# AL-115 証跡: 実 Docker の安全試験を CI で必ず実行し、SKIP を失敗にする

基準コミット: b072462（main）。作業ブランチ: `claude/al-115-ci-safety-gate`。

## 閉じる指摘
| 指摘 | 重大度 | 内容 | 対応 |
|---|---|---|---|
| G1-F1 | high | CI の「safety の SKIP なし」は safety の試験しか見ない。実 Docker の試験は safety でなく、CI では全部 SKIP | 実 Docker の試験に safety を付け、CI で固定イメージを事前取得 |
| G3-F7・G6-F4・G7-F3 | medium | 同じ問題（`tests/security/*_docker.py`、`test_semgrep_skips_docker.py`、`test_gitleaks_trivy_gaps_docker.py`、`test_al099_gaps_docker.py`、`test_boundary_docker.py` ほか） | 同上 |
| G3（AL-052 基準 2） | medium | 実 Docker の試験は固定イメージが要るが、CI は取得しない | `ci.yml` で `docker pull <name>@sha256:...` |
| G7-F4・G1-F12（一部） | low・info | safety モジュールのモジュールごとの SKIP は関門に見えない。関門自体の試験が無い | `tests/conftest.py` で収集の失敗に変える。関門の試験を追加 |
| G1-F8（一部） | low | `tests/unit/test_release_gate.py:33` の `assert ... or True` は常に真 | ゲートの振る舞いを確かめる assert に置き換え |

G1-F8 の残り（配布ゲートをリリースの手順や台本から呼ぶこと、現在のライセンス状態を safety 試験が直接確かめていること）は扱っていない。

## 変更内容
1. **safety の付与**（モジュールの `pytestmark`、`test_test_runner.py` は関数のデコレーター）

   | ファイル | 項目数 | 使う固定イメージ |
   |---|---|---|
   | tests/security/test_host_repro_docker.py | 11 | python（TEST_IMAGE） |
   | tests/security/test_host_repro_spec_hidden_docker.py | 3 | python |
   | tests/security/test_invalid_utf8_docker.py | 15 | python |
   | tests/security/test_redteam_inputs_docker.py | 8 | python・semgrep・gitleaks |
   | tests/security/test_repro_docker.py | 7 | python |
   | tests/security/test_stdlib_shadowing_docker.py | 19 | python |
   | tests/integration/test_al099_gaps_docker.py | 10 | semgrep・gitleaks・trivy（合成の空 DB） |
   | tests/integration/test_app_lab_docker.py | 9 | busybox（PROBE_IMAGE）・python（TESTER_IMAGE） |
   | tests/integration/test_boundary_docker.py | 4 | busybox |
   | tests/integration/test_codegraph_docker.py | 1 | semgrep |
   | tests/integration/test_codemap_docker.py | 1 | semgrep |
   | tests/integration/test_codex_container_docker.py | 1 | python（`--network none` で偽の codex を載せたイメージを作る） |
   | tests/integration/test_container_timeout_kill_docker.py | 10 | python・busybox |
   | tests/integration/test_external_finding_e2e.py | 3 | python |
   | tests/integration/test_gitleaks_docker.py | 1 | gitleaks |
   | tests/integration/test_gitleaks_trivy_gaps_docker.py | 9 | gitleaks・trivy（合成の空 DB） |
   | tests/integration/test_pull_never_docker.py | 9 | なし（実在しないダイジェスト参照） |
   | tests/integration/test_semgrep_docker.py | 6 | semgrep |
   | tests/integration/test_semgrep_skips_docker.py | 8 | semgrep |
   | tests/integration/test_wrapper_sinks_docker.py | 2 | semgrep |
   | tests/unit/test_test_runner.py（`test_container_runs_unittest` 2・`test_container_has_no_network_and_cannot_write_snapshot` 1） | 3 | python |
   | 合計 | 140 | |

   方針は「レジストリから取得できる固定イメージだけで動く実 Docker の試験はすべて safety」。検出の確認（semgrep・codemap など）も
   含めた。どれが安全境界かを個別に選ぶより漏れが無く、`tests/unit/test_docker_safety_marks.py` で機械的に強制できるため。

2. **safety にしない例外**（`tests/unit/test_docker_safety_marks.py` の `EXEMPT` と同じ）

   | ファイル | 理由 |
   |---|---|
   | tests/integration/test_trivy_docker.py | Trivy の脆弱性 DB をネットワーク（mirror.gcr.io）から取得する。固定イメージの取得以外の外部到達 |
   | tests/integration/test_test_deps_container.py | 実 PyPI から wheel を取得する（外部到達） |
   | tests/integration/test_bandit_docker.py | `aegis-local/bandit` はレジストリに無い。作成（infra/scanners/bandit/build.sh）は固定の基底と sha256 固定の wheel だが、wheel を PyPI から取得する。さらに出来たダイジェストが固定値と一致することは記録された環境（scanners.lock.json の verified_platform: Docker 29.9.3。この環境のイメージストアは containerd）でだけ確認済み。GitHub Actions のランナーの Docker・イメージストアでは未確認で、一致しなければ `name@digest` で引けない |
   | tests/integration/test_opengrep_docker.py | `aegis-local/opengrep` はレジストリに無い。作成に GitHub リリースの取得と cosign の Rekor・TUF への照会（外部到達）が要る |

   Bandit・Opengrep のイメージを CI で作ることは見送った。作成が固定イメージの取得だけで閉じず、ダイジェストの再現も CI では未確認のため。
   CI で作るなら、ランナーで固定値と一致することを確かめてから別 Issue で行う。

3. **CI の事前取得**（`.github/workflows/ci.yml`）: python ジョブの mypy の後、試験の前に次を実行する。
   ```
   uv run python -I scripts/pinned_images.py > "$RUNNER_TEMP/pinned-images.txt"
   test -s "$RUNNER_TEMP/pinned-images.txt"
   while read -r ref; do case "$ref" in *@sha256:<64 文字>) ;; *) exit 1 ;; esac; docker pull "$ref"; done
   ```
   `scripts/pinned_images.py` は製品の定数（`boundary_check.PROBE_IMAGE`・`active_netns.TESTER_IMAGE`・`test_runner.TEST_IMAGE`・
   `semgrep.IMAGE_PIN`・`codemap.runner.IMAGE_REF`・`gitleaks.GITLEAKS_IMAGE`・`trivy.TRIVY_IMAGE`）を読み、ダイジェスト参照で無いもの・
   `aegis-local/` を含めば失敗する。値は書き写していない。試験は、この一覧が `test_image_pinning._product_image_refs()` のうち
   `aegis-local/` 以外と一致することを確かめる（新しいイメージを足して取得し忘れると失敗する）。現在の一覧:
   ```
   busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec
   ghcr.io/aquasecurity/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb
   python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
   semgrep/semgrep@sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062
   zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
   ```
   actions は SHA 固定のまま（`actions/checkout`・`actions/setup-node` のみ）。新しい action は足していない。
   ジョブの timeout は 15 分から 40 分にした（下の実測で実 Docker の試験だけで約 5 分、semgrep のイメージは約 1.6 GB）。

4. **モジュールごとの SKIP**（`tests/conftest.py`）: `pytest_make_collect_report` の wrapper で、モジュールの収集結果が SKIP かつ
   ソースに `mark.safety`（`pytest.mark.safety`・`from pytest import mark` の `mark.safety`）があれば、収集の失敗に変える
   （`safety module skipped at collection (release-blocking): <理由>`）。解析できないソースは safety とみなす。収集の失敗で pytest は
   非 0 で終わり、`scripts/check-python.sh`（`set -e`）も失敗する。項目単位の SKIP・XFAIL は従来どおり JUnit の safety 印で検出する。

5. **G1-F8**: `test_scanner_lock_blocks_distribution_until_legal_review` の常に真の assert を、(a) `distribution_blockers()` が未確認の
   検査器の一覧とちょうど一致、(b) 全件 `legal_reviewed` の写しで配布可、(c) 1 件を `unconfirmed` に戻すと配布不可、に置き換えた。
   既存の `assert not lock.distribution_allowed()` は残した。

## 試験と結果（2026-12-03、linux/amd64、Docker 29.9.3（containerd イメージストア）、Python 3.13.18、pytest 9.2.0、uv 0.11.32）

safety の試験数（`uv run pytest --collect-only -q -m safety`）:

| | safety | 全体 |
|---|---|---|
| 変更前（b072462） | 4008 | 4897 |
| 変更後 | 4163 | 4912 |

増分 155 = 実 Docker の試験 140 + 新しい試験 15（関門 7・付与と事前取得 8）。

| コマンド | 結果 |
|---|---|
| `uv run ruff check .` | All checks passed |
| `uv run ruff format --check .` | 620 files already formatted |
| `uv run mypy` | Success: no issues found in 126 source files |
| `uv run pytest -q tests/unit/test_release_gate.py tests/unit/test_check_python_gate.py tests/unit/test_docker_safety_marks.py tests/unit/test_image_pinning.py tests/unit/test_supply_chain.py` | 59 passed |
| `scripts/check-python.sh -p no:cacheprovider -q`（safety にした実 Docker の 20 ファイル＋`test_external_finding_e2e.py`＋`tests/unit/test_test_runner.py`、固定イメージはローカルにある状態） | **148 passed、0 skipped（283 秒）**、`safety tests: no skips` |

変更前のコードでの新しい試験（実装を stash して実行）: 15 件中 5 件が失敗
（モジュールごとの SKIP 3 件、`test_docker_tests_are_safety_except_listed_exemptions`、`test_ci_prepulls_pinned_images_by_digest_before_tests`）。
項目単位の SKIP・XFAIL の関門の試験は変更前も通る（既存の振る舞いの固定）。

全体の試験（`scripts/check-python.sh` を引数なし）は、他の作業と機械を共有しているため実行していない。

## 既知の制限
- **GitHub Actions での実行は未確認**（push していない）。ランナー（cgroup v2、Docker の既定のイメージストア）で実 Docker の試験が
  すべて通るかは、最初の CI 実行で確かめる必要がある。通らなければ CI は失敗する（SKIP で素通りにはならない）。
  ここでの実行は固定イメージにタグも付いた環境で、CI はダイジェストでだけ取得する（試験はダイジェスト参照でだけ確認しているため影響は無い見込み）。
- Bandit・Opengrep の実ツール試験、Trivy の実 DB での試験、PyPI からの依存導入の試験は CI で動かない（上の例外）。
- Docker の無い開発環境では `scripts/check-python.sh` が失敗する（意図どおり）。
- 収集されない・`-m`/`-k`/`--deselect` で外された safety 試験、パッケージや下位の conftest での SKIP は関門に見えない。
  期待する safety 試験数の下限を CI で確かめることは別 Issue。
- `test_codex_container_docker.py` の基底イメージ（`BASE`）は製品の定数と同じ値を試験側に書いている。事前取得の一覧に含まれることは
  `test_prepull_list_includes_images_used_directly_by_safety_docker_tests` で確かめる。
