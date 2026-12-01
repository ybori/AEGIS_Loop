#!/usr/bin/env bash
# Opengrep 検査イメージを管理工程で作る（ADR-019）。検査ごとには実行しない。
#
# 1. 公式リリース（固定版）のバイナリと、その cosign 署名（.sig）・証明書（.cert）を取得する。
# 2. バイナリの sha256 を、この台本に固定した値と照合する（不一致なら中止）。
#    リリースは checksum ファイルを公開していないため、固定値は ADR-019 の検証時に記録したもの。
# 3. cosign verify-blob で署名を検証する（必須。cosign 2.x が必要）。証明書の発行者（GitHub Actions の OIDC）と
#    署名した workflow（opengrep/opengrep の rolling-release.yml@refs/heads/main）を完全一致で要求する。
#    cosign は Rekor（透明性ログ）と Sigstore の TUF ルートを参照するため、この手順はネットワークを使う。
# 4. ネットワークなしでビルドする（--network none）。基底は scratch（バイナリ 1 個だけ）。
# 5. 再現性のためタイムスタンプを固定する（SOURCE_DATE_EPOCH=0 + rewrite-timestamp）。
#
# 表示されたダイジェストが config/scanners.lock.json と aegis_adapters/opengrep.py の固定値と
# 一致しない場合、そのイメージは検査に使われない（アダプターはダイジェストで実行し、--pull never）。
#
# ライセンス: Opengrep は LGPL-2.1。AEGIS はこのバイナリもイメージも再配布しない（利用者の管理工程が
# 公式リリースから取得して手元で作る）。
set -euo pipefail

version="v2.1.0"
asset="opengrep_linux_x86"
sha256="d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974"
identity="https://github.com/opengrep/opengrep/.github/workflows/rolling-release.yml@refs/heads/main"
issuer="https://token.actions.githubusercontent.com"
base="https://github.com/opengrep/opengrep/releases/download/${version}/${asset}"
tag="aegis-local/opengrep:${version#v}"
cosign="${COSIGN:-cosign}"

here="$(cd "$(dirname "$0")" && pwd)"
if ! command -v "$cosign" >/dev/null 2>&1; then
  echo "error: cosign (2.x) is required to verify the Opengrep release signature" >&2
  exit 1
fi
ctx="$(mktemp -d)"
trap 'rm -rf "$ctx"' EXIT
dl="$ctx/download"
mkdir "$dl"
curl -fsSL --proto '=https' --tlsv1.2 -o "$dl/opengrep" "$base"
curl -fsSL --proto '=https' --tlsv1.2 -o "$dl/opengrep.cert" "${base}.cert"
curl -fsSL --proto '=https' --tlsv1.2 -o "$dl/opengrep.sig" "${base}.sig"

echo "${sha256}  $dl/opengrep" | sha256sum -c -
"$cosign" verify-blob \
  --cert "$dl/opengrep.cert" \
  --signature "$dl/opengrep.sig" \
  --certificate-identity "$identity" \
  --certificate-oidc-issuer "$issuer" \
  "$dl/opengrep"

cp "$here/Dockerfile" "$ctx/Dockerfile"
cp "$dl/opengrep" "$ctx/opengrep"
rm -rf "$dl"
SOURCE_DATE_EPOCH=0 docker buildx build \
  --network none \
  --build-arg SOURCE_DATE_EPOCH=0 \
  --provenance=false --sbom=false \
  --output "type=docker,name=${tag},rewrite-timestamp=true" \
  "$ctx"
docker image inspect --format '{{.Id}}' "${tag}"
