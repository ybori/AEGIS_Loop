#!/usr/bin/env bash
# Bandit 検査イメージを管理工程で作る（ADR-017）。検査ごとには実行しない。
#
# 1. requirements.txt（版・sha256 固定）の wheel をホストの pip で取得する（--require-hashes、wheel のみ）。
# 2. ネットワークなしでビルドする（--network none）。コンテナ内でも --no-index で同じハッシュを再検証して導入。
# 3. 再現性のためタイムスタンプを固定する（SOURCE_DATE_EPOCH=0 + rewrite-timestamp）。
#
# 表示されたダイジェストが config/scanners.lock.json と aegis_adapters/bandit.py の固定値と
# 一致しない場合、そのイメージは検査に使われない（アダプターはダイジェストで実行する）。
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tag="aegis-local/bandit:1.9.4"
ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
cp "$here/Dockerfile" "$here/requirements.txt" "$ctx/"
mkdir "$ctx/wheels"
python3 -m pip download --disable-pip-version-check --no-input \
  --require-hashes --only-binary :all: --no-deps \
  --platform manylinux_2_28_x86_64 --python-version 3.13 --implementation cp \
  -r "$here/requirements.txt" -d "$ctx/wheels"
SOURCE_DATE_EPOCH=0 docker buildx build \
  --network none \
  --build-arg SOURCE_DATE_EPOCH=0 \
  --provenance=false --sbom=false \
  --output "type=docker,name=${tag},rewrite-timestamp=true" \
  "$ctx"
docker image inspect --format '{{.Id}}' "${tag}"
