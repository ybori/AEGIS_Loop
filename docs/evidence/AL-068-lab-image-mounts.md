# AL-068 能動検査ラボの対象イメージとマウント元の制限 の記録

- 実施日: 2026-12-02 / 優先度: P1 / 要件: FR19 NFR01 / テスト: T28
- 起点: 脅威モデル §8 G3、[AL-054 独立再レビュー](AL-054-independent-review.md) の L-2
- 判断: 2026-12-02 利用者「推奨で進めて」により推奨案を採用（[AL-068](../issues/AL-068.md)）
- 設計: ADR-024（[追記 2026-12-02、AL-068](../adr/ADR-024-container-isolation-for-active-testing.md)）
- ベース: `claude/eager-pascal-n4sy35`（426fd31）/ ブランチ: `claude/al-068-lab-image-mounts`
- 能動検査は引き続き API・CLI に配線していない（`docker_app_lab` は製品の入口から呼ばれず、試験からのみ呼ばれる）。
- 実装: `apps/api/src/aegis_api/boundary_check.py`（`_IMAGE_REF`・`AppLabImageUnavailableError`・`_checked_snapshot_root`・
  `_validate_app_launch`・`_require_local_image`・`docker_app_lab`）。他の関数・モジュールの冒頭説明は変更していない。

## 欠陥と修正前の再現
ベース（426fd31）の `apps/api/src` を `git archive` で取り出し、`PYTHONPATH` でそのコードを読み込んで
`_validate_app_launch` を直接呼んだ。修正後は同じスクリプトを作業ツリーのコードで実行した（手順は末尾）。

| 入力 | 修正前（426fd31） | 修正後 |
|---|---|---|
| `python:3.13-slim`（タグ） | 受理 | 拒否 |
| `python`（暗黙の latest） | 受理 | 拒否 |
| `python:3.13-slim@sha256:<64 hex>`（タグ＋ダイジェスト） | 受理 | 拒否 |
| `python@sha256:168d3a5d10f2`（短いダイジェスト） | 受理 | 拒否 |
| `python@sha256:<64 hex>\n`（末尾の改行。`re.match` と `$` が通す） | 受理 | 拒否 |
| `python@sha256:<64 桁の大文字 hex>` | 拒否 | 拒否 |
| マウント元 `/` | 受理（`-v /:/x:ro`） | 拒否（スナップショットの外） |
| マウント元 `/root`（ホーム） | 受理 | 拒否 |
| マウント元 `/var/run/docker.sock` | 受理（この環境では `srw-rw---- root docker`） | 拒否 |
| スナップショット内のホームへのシンボリックリンク | 受理（リンクのまま `-v` に渡す） | 拒否（解決した実体で判定） |
| `<snapshot>/../..` | 受理 | 拒否（`..` を含む） |
| `docker run` の `--pull never` | 無し | 有り |
| 起動前のローカル確認（`docker image inspect`） | 無し | 有り（無ければ起動しない） |

`--pull never` の効き方（この環境の Docker 29.9.3、ローカルに無い合成ダイジェスト `busybox@sha256:000…0`）:
`docker image inspect` は `No such image`（rc=1）、`docker run --rm --pull never <ref> true` は
`Error response from daemon: No such image`（rc=125、0.021 秒）で、取得は試みない。

## 変更
### 対象イメージ（ダイジェストのみ・取得しない）
1. `_IMAGE_REF` を Docker の参照文法（小文字）に沿ったダイジェスト参照だけの正規表現にした:
   `[レジストリ[:ポート]/]要素[/要素…]@sha256:<64 桁の小文字 hex>`。要素は `[a-z0-9]+` を `.`・`_`・`__`・`-` で区切ったもの。
   `fullmatch` で照合し（末尾の改行を通さない）、長さは 255 文字まで。タグ・タグ＋ダイジェスト・大文字・桁数違い・
   `sha256` 以外・イメージ ID だけ（`sha256:…`）・空の要素・`-` 始まりを拒否する。
2. `docker_app_lab` は起動前に `_require_local_image` で `docker image inspect --format {{.Id}} <ref>` を実行し、失敗
   （ローカルに無い）・docker を起動できない・時間切れのいずれでも `AppLabImageUnavailableError`（`AppLabError` の
   サブクラス）で起動しない。
3. 対象の `docker run -d` に `--pull never` を付けた（確認と起動の間に消えた場合もデーモンは取得しない。実 Docker で確認）。

### マウント元（スナップショット配下のみ）
4. `docker_app_lab(..., snapshot_root=...)`・`_validate_app_launch(..., snapshot_root)` を追加した。マウント元の許可範囲は、
   呼び出し側（製品）がその実行のために作ったスナップショット（`export_snapshot` の書き出し先。製品の作業領域は
   `Settings.work_dir` 配下）を明示的に渡す。ラボ側で推測しない。マウントがあるのに `snapshot_root` が無ければ拒否する。
5. `snapshot_root` 自体の検証（`_checked_snapshot_root`）: 絶対パス・`..` 無し・シンボリックリンクでない・実在するディレクトリ。
   解決後がファイルシステムの根、ホーム、ホームの祖先なら「広すぎる」として拒否する。
6. 各マウント元: 絶対パス・`..` 無し・NUL 無し。`Path.resolve(strict=True)` で途中の要素を含むシンボリックリンクを解決し、
   実体が `snapshot_root` の実体そのものかその配下でなければ拒否する（文字列の前方一致ではなく親の一覧で判定するため
   `snapshot-evil` のような兄弟は通らない）。実体がディレクトリか通常ファイルでなければ拒否する（ソケット・FIFO・デバイス）。
   `-v` には判定した実体のパスを読み取り専用（`:ro`）で渡す（リンクのまま渡さない）。

### 順序（変更なし・ADR-024 に明記）
対象のコードは固定の隔離設定（`--network none`・`_LAB_HARDENING`）で起動し、その後に境界を測る。この順序は AL-058 の
ADR-024 追記に記載済みで、本変更では変えていない。AL-068 の追記で「対象のコードは測定の前に動く」ことと、その範囲を
本変更で限定したこと（ローカルのダイジェスト固定イメージ・スナップショットの読み取り専用マウントだけ）を明記した。

## 試験
### 追加（失敗する試験を先に書き、修正前のコードでは import 失敗・受理で落ちることを確認してから実装した）
`tests/unit/test_app_lab.py`（`@pytest.mark.safety`、Docker 非依存、7 件 → 44 件）:

- ダイジェスト参照の受理 5 件（レジストリ・ポート・`library/`・`_`/`-` 入り）、拒否 16 件（タグ、暗黙の latest、レジストリ付きタグ、
  タグ＋ダイジェスト、大文字、短い・長い、`sha512`、アルゴリズム無し、イメージ ID のみ、大文字のリポジトリ、末尾の改行、
  `-` 始まり、空の要素、区切りの連続、長すぎる）。
- `snapshot_root` の必須化・相対・不在・ファイル・`/`・ホームとその祖先・シンボリックリンクの根を拒否。
- スナップショットの外のマウント元: `/`・`/etc`・`/var/run/docker.sock`・`/run/docker.sock`、ホーム、データディレクトリの代役
  （`aegis.sqlite` を含む）とその中のファイル、別の実行の作業領域、前方一致だけ同じ兄弟（`snapshot-evil`）、作業領域の親、`tmp_path`。
- `..`（外へ出るもの、解決すると内側に戻るものの両方）。
- シンボリックリンクでの脱出: ディレクトリへ、ファイルへ、相対の `../..`、途中の要素がリンク。内側を指すリンクは解決後の実体で
  マウントされること。
- ソケット・FIFO（配下にあっても）、`:` を含むマウント元。
- docker の代役: `image inspect` が起動（`run -d`）より前に 1 回だけ呼ばれ、起動引数に `--pull never` がイメージ参照より前にあり、
  `--network none` とスナップショットの `:ro` マウントがあること。ローカルに無い場合は `image inspect` だけが呼ばれて
  `AppLabImageUnavailableError`（`run` も `pull` も無い、検査器に渡らない）。docker を起動できない場合も同じ例外。
  不正なイメージ・マウントでは docker を一度も呼ばない。

`tests/integration/test_app_lab_docker.py`（実 Docker、4 件 → 8 件、safety マーカー無しは既存の方針どおり）:

- `test_app_lab_refuses_missing_digest_image_without_pulling`: ローカルに無いダイジェスト参照で、実 docker への呼び出しが
  `image inspect` の 1 回だけで止まり、試験後もイメージがローカルに無い（取得されていない）。
- `test_pull_never_refuses_on_daemon_even_if_local_check_is_bypassed`: 起動前の確認を無効にした代役で、実デーモンが
  `--pull never` により `No such image` で起動を拒否し、取得もしない。
- `test_app_lab_refuses_tag_ref_even_when_tag_is_local`: タグ `python:3.13-slim` がローカルにあっても、タグ・タグ＋ダイジェストは
  docker を呼ぶ前に拒否。
- `test_app_lab_refuses_mounts_outside_snapshot`: 製品の `export_snapshot` で書き出したスナップショットに対し、データディレクトリの代役・
  元のリポジトリ・ホーム・`/`・docker.sock・スナップショット内のリンク経由・`..` を docker を呼ぶ前に拒否。

### 既存の試験の変更（安全でない挙動を正としていた部分の書き換え。アサーションは弱めていない）
1. `tests/unit/test_app_lab.py::test_rejects_bad_port`・`test_rejects_nul_in_command`: 正の入力として使っていたタグ
   `python:3.13-slim` を固定のダイジェスト参照 `python@sha256:168d3a5d…` にした（検査している内容はポート・コマンドで同じ）。
2. `test_mounts_are_read_only_and_validated`: マウント元を任意の `tmp_path` から、作業領域の代役
   （`<tmp>/work/lab-1/snapshot/app`）にし、`snapshot_root` を渡すようにした。読み取り専用・相対パス拒否・不在拒否・コンテナ側の
   不正パス拒否のアサーションはそのまま。スナップショットの根そのもの・配下のファイルのマウントの受理を追加した。
3. `test_app_lab_raises_when_target_never_ready`・`test_app_lab_yields_when_target_ready`: タグをダイジェスト参照にし、docker の代役が
   `image inspect` に応答するようにした（既定はローカルにある扱い）。応答しない対象を渡さない・破棄するのアサーションは同じ。
4. `tests/integration/test_app_lab_docker.py`: 合成アプリを `_readable_copy`（任意の場所への複製）ではなく、合成アプリをコミットした
   一時リポジトリから製品の `export_snapshot` で `<tmp>/work/lab-<id>/snapshot` へ書き出し、`snapshot_root` を渡すようにした
   （既存 3 件）。対象イメージは元から `TESTER_IMAGE`（ダイジェスト固定）。VERIFIED・8 脆弱性の検出・安全な双子の誤検出 0・
   無人実行・到達の記録のアサーションは同じ。
5. AL-052 の `tests/unit/test_image_pinning.py` は変更せず合格（製品ソースにタグ指定の参照を追加していない）。

## 結果（この環境で実行）
環境: Python 3.13.18、uv 0.11.32、pytest 9.2.0、Docker 29.9.3、固定イメージ
`python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7`・
`busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec`（どちらもローカルにあるもの。取得していない）。
依存の追加なし（`pathlib`・`re`・`subprocess` は標準ライブラリ）。ライセンスの変化なし。

| 項目 | 結果 |
|---|---|
| `uv run ruff check .` / `uv run ruff format --check .` / `uv run mypy` | 合格（format: 448 ファイル（この記録を含む）、mypy: 116 ファイルで問題なし） |
| `tests/unit/test_app_lab.py`・`tests/integration/test_app_lab_docker.py`・`tests/unit/test_image_pinning.py`・`tests/unit/test_active_lab_binding.py` | 88 passed（実 Docker 8 件を含む、SKIP 0） |
| 実 Docker: ダイジェスト固定の対象ラボで `boundary_report()` が VERIFIED、8 脆弱性を検出・安全な双子の誤検出 0 | 合格（`test_isolated_app_lab_boundary_and_active_test`、3.95 秒） |
| 実 Docker: 無人実行（束ごとの境界の再測定 2 回以上・全送信到達） | 合格（19.92 秒） |
| `scripts/check-python.sh -q -rs`（全体、修正後） | 2024 passed / 16 skipped、"safety tests: no skips"（309.70 秒） |

SKIP 16 件: Bandit のイメージ未作成 7 件、Opengrep のイメージ未作成 8 件、Trivy の DB 取得の失敗 1 件（この環境のネットワークによる。
TLS 検証は無効にしていない）。いずれも safety マーカーではない。修正前の全体の件数は今回測っていない
（本変更で増えたのは上の 2 ファイルの 41 件: unit 7→44、integration 4→8。どの試験も削除・SKIP にしていない）。

### 検出力確認（ミューテーション、実施後に元へ戻した）
`tests/unit/test_app_lab.py` と `tests/integration/test_app_lab_docker.py`（52 件、実 Docker を含む）を、1 か所ずつ壊したコードに対して実行した。
どの変異も 1 件以上の試験で検出された。

| 変異 | 失敗した試験 |
|---|---|
| 修正前の正規表現（タグ可）に戻す | 14 件 |
| `fullmatch` の代わりに `$` 付きの `match` | 1 件 |
| `--pull never` を外す | 2 件 |
| 起動前のローカル確認をしない | 4 件 |
| シンボリックリンクを解決しない（存在するパスは `abspath` で判定） | 3 件 |
| スナップショット配下の判定をしない | 6 件 |
| `..` を許す | 1 件 |
| ソケット・FIFO を許す | 1 件 |
| `snapshot_root` の広さ（根・ホーム）を確かめない | 1 件 |

## 既知の制限
- `snapshot_root` は呼び出し側を信頼して受け取る。ラボ側で確かめられるのは「広すぎない・リンクでない・実在するディレクトリ」までで、
  それが製品の `export_snapshot` で作った作業領域かどうかは証明しない。能動検査を製品に配線するときは、`Settings.work_dir` 配下に
  実行ごとに作った書き出し先（`scan_worker` と同じ形）を渡すこと（未配線）。
- 判定（`resolve`）と `docker run` のマウントの間に、スナップショットの中身をシンボリックリンクに差し替えられると、Docker はマウント時に
  リンクを辿る（TOCTOU）。スナップショットは製品が作る 0700 の作業領域の配下で、対象コンテナからは読み取り専用のため、差し替えには
  ホスト上で同じ利用者の権限が要る。残余として記録する。
- ダイジェストは内容の同一性を固定するだけで、イメージの出所（署名）や中身の安全性は確かめない。利用者がローカルに用意した
  イメージをそのまま起動する。
- レジストリのダイジェストを持たない（ローカルでビルドしただけの）イメージを `name@sha256:` で参照できるかは確かめていない。
  イメージ ID だけ（`sha256:…`）の指定は今回の文法では受け付けない（必要なら ADR で判断する）。
- 対象のコードは境界の測定の前に動く（順序は変えていない。ADR-024 の AL-068 追記）。
- 境界プローブ・検査器（`PROBE_IMAGE`・`TESTER_IMAGE`）の `docker run` には今回も `--pull never` を付けていない
  （AL-052 でダイジェスト固定済みのため取得しても内容は同じだが、未取得ならレジストリへ接続しうる）。範囲外（並行する AL-066 の
  変更箇所と重なるため）。別 Issue で扱う。
- 能動検査は API・CLI に未配線（部品のみ）。

## 再現手順
```sh
git checkout claude/al-068-lab-image-mounts
uv sync
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run pytest -q -rs tests/unit/test_app_lab.py tests/integration/test_app_lab_docker.py \
  tests/unit/test_image_pinning.py tests/unit/test_active_lab_binding.py
scripts/check-python.sh -q -rs
```

修正前の挙動の確認（ベースのコードを読み込む）:

```sh
mkdir -p /tmp/al068-base
git archive 426fd31 apps/api/src | tar -x -C /tmp/al068-base
PYTHONPATH=/tmp/al068-base/apps/api/src uv run python <確認スクリプト>
```

確認スクリプトは `_validate_app_launch` に上表の入力を渡して受理・拒否を表示し、`inspect.getsource(docker_app_lab)` に
`"--pull"` と `inspect` が含まれるかを表示するだけのもの（ネットワークに接続しない、docker を起動しない）。実 Docker の確認は、
固定イメージ 2 つがローカルにある状態で `tests/integration/test_app_lab_docker.py` を実行する（無ければ SKIP）。
