# ADR-014 固定テスト用の依存パッケージ導入

- 状態: 提案（レビュー待ち）
- 日付: 2026-11-30
- 関連: AL-042, AL-038, ADR-013, ADR-005, ADR-009, FR11, NFR01, T11, [PyGoat での検証](../evidence/OSS-pygoat-validation.md)

## 背景
ADR-013 の固定テスト実行は、`--network none` の使い捨てコンテナに第三者パッケージを入れずに
`python -m unittest` を実行する。そのため Flask・Django などに依存する実プロジェクトでは、
テストが import の段階で失敗し、修正の再検証が `verified` に到達できない（PyGoat 検証 §2 では unknown）。

依存を入れるにはネットワークが必要だが、テスト実行コンテナにネットワークを与えることも、
対象リポジトリが制御する入力（requirements.txt）で取得先や実行内容を選ばせることも、安全境界を緩める。

## 決定
1. **導入と実行を分ける。** 依存の取得・展開はテストコンテナの外で行い、テストは従来どおり
   `--network none --read-only --cap-drop ALL --user 65534` 等のコンテナで実行する。導入済み依存は
   読み取り専用で `/deps` にマウントし、`PYTHONPATH=/deps` を渡す。
2. **導入時に対象・パッケージのコードを一切実行しない。**
   - wheel のみ（`uv pip install --only-binary :all:`）。sdist のビルド・`setup.py`・ビルドバックエンドは動かさない。
   - 導入は wheel の展開だけ（uv はインストール後スクリプトを持たず、`--compile-bytecode` も使わない）。
3. **対象に取得先を選ばせない。** 取得先は既定の PyPI（`https://pypi.org/simple`）に固定（`--default-index`）。
   - requirements.txt は自前の厳密な解析器で読み、受け付けるのは「名前・extras・バージョン指定・環境マーカー」だけ。
   - 拒否: オプション行すべて（`-e` `-r` `-c` `-i` `--index-url` `--extra-index-url` `--trusted-host` `-f` `--hash` `--pre` 等）、
     URL・VCS（`git+` 等）・`file:`・パス・直接参照（`name @ url`）、行継続、環境変数展開（`$` `%`）、
     許可外の識別子を含むマーカー。1 行でも拒否なら全体を拒否。
   - 解析結果を正規化した別ファイルだけを導入器に渡す（元ファイルは渡さない）。
   - 導入器は利用者設定・対象の設定を読まない: `--no-config` `--no-sources` `--no-python-downloads`、
     作業ディレクトリは対象スナップショットの外、環境変数は PATH・プロキシ・CA 設定だけを引き継ぐ
     （`UV_*`/`PIP_*` の取得先指定や秘密情報は渡さない）。
4. **元（base）から 1 回だけ導入し、元と候補で同じ依存を使う。** requirements.txt は差分の禁止パス
   （`aegis_core.patching.FORBIDDEN_NAMES`）であり、候補で変わることはないが、念のため導入は元スナップショットからのみ行う。
   導入結果の全ファイルの (相対パス, sha256) のダイジェストを記録し、各側の実行直前に再計算して一致しなければ unknown。
5. **失敗は unknown（合格にしない）。** 解析拒否・導入器なし・導入失敗・時間超過（既定 600 秒）・
   容量超過（500 MB / 50,000 ファイル）・通常ファイル以外（シンボリックリンク等）・ダイジェスト不一致は、
   両側のテスト結果を unknown にし、理由を監査（`repair.test_dependencies`）に残す。成功時もダイジェストと導入したパッケージ一覧を監査に残す。
6. **既定は無効。** 新設定 `accept_test_dependency_install`（既定 false）。依存導入ランナーが選ばれるのは
   「静的コンテナ境界 VERIFIED」かつ `accept_container_test_boundary = true` かつ `accept_test_dependency_install = true` のときだけ。
   いずれかが欠ければ ADR-013 の挙動のまま。
7. 対象 Python は検査イメージ（python:3.13-slim, x86_64）に合わせ `--python-version 3.13 --python-platform x86_64-manylinux_2_28` で解決する。

## 検討した代替案
- テストコンテナにネットワークを与えて `pip install`: 対象コードがネットワークに到達できるため不採用。
- sdist も許可してビルド用コンテナで構築: ビルドは任意コード実行であり、境界の追加検証が必要なため今回は見送り（unknown のまま）。
- 対象の lockfile（uv.lock / poetry.lock）を解釈: 取得先 URL を含み得るため、今回は requirements.txt のみ。

## 残リスク
- **サプライチェーン:** PyPI のパッケージ（推移的依存を含む）は第三者が公開したもの。バージョン未固定の要件は導入時点の最新版になる。
  wheel にも悪意あるコードは含まれ得て、それは**隔離コンテナ内でテスト実行時に実行される**（ネットワークなし・読み取り専用・非 root だが、コンテナは VM ではない: TH17）。
  受け入れは利用者の明示判断で、既定は無効。
- ハッシュ固定（`--hash` / `--require-hashes`）は未対応（オプション行として拒否 → unknown）。
- 導入中のディスク使用量は事後に検査する（ダウンロード途中の上限ではない）。上限超過は unknown。
- pyproject.toml の依存・`requirements/*.txt` 等の別ファイル・`.pth` を前提とするパッケージは未対応。
- PyPI への到達は運用者のネットワーク（プロキシ）に依存する。到達できなければ unknown。
