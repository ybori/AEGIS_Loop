#!/usr/bin/env bash
# Codex CLI 実行イメージを管理工程で作る（AL-050 / ADR-022）。呼び出しごとには実行しない。
#
# 1. npm レジストリから @openai/codex@0.172.0-linux-x64 の tarball を取得し、
#    固定した sha512（npm の dist.integrity）と一致することを確かめる。
# 2. tarball から静的リンクの codex 実行ファイルだけを取り出す（他の同梱物は入れない）。
# 3. ネットワークなしでビルドし、タイムスタンプを固定する。表示されたイメージ ID（sha256:…）を
#    config.toml の [model] container_image に書く。
#
# x86_64 のみ。ログインはこのスクリプトでは行わない（利用者がホストで `codex login` 済みの
# 認証ファイルを、AEGIS が実行時に読み取り専用でマウントする）。
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
version="0.172.0"
tag="aegis-local/codex:${version}"
integrity="sha512-YJq6Wz3PFXV5LZ0OQc3/o+gpM3pLmQ/8n8uM2zF/m0O/8zED+uSPT8Ln1KGRrqR8Q6eon9YdWlhueAunVTZ+eg=="
if [ "$(uname -m)" != "x86_64" ]; then
  echo "only x86_64 is supported by this build script" >&2
  exit 1
fi
ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
cp "$here/Dockerfile" "$ctx/"
(cd "$ctx" && npm pack --silent "@openai/codex@${version}-linux-x64" >/dev/null)
tgz="$ctx/openai-codex-${version}-linux-x64.tgz"
actual="sha512-$(python3 -I -c 'import base64,hashlib,sys; print(base64.b64encode(hashlib.sha512(open(sys.argv[1],"rb").read()).digest()).decode())' "$tgz")"
if [ "$actual" != "$integrity" ]; then
  echo "integrity mismatch: $actual" >&2
  exit 1
fi
tar -xzf "$tgz" -C "$ctx" package/vendor/x86_64-unknown-linux-musl/bin/codex
mv "$ctx/package/vendor/x86_64-unknown-linux-musl/bin/codex" "$ctx/codex"
rm -rf "$ctx/package" "$tgz"
SOURCE_DATE_EPOCH=0 docker buildx build \
  --network none \
  --build-arg SOURCE_DATE_EPOCH=0 \
  --provenance=false --sbom=false \
  --output "type=docker,name=${tag},rewrite-timestamp=true" \
  "$ctx"
docker image inspect --format '{{.Id}}' "${tag}"
