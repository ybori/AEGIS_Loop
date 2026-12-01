# AEGIS Loop 用 Codex CLI 実行イメージ（AL-050 / ADR-022）。build.sh から管理工程で 1 回だけ作る。
# 基底は ADR-017 と同じ python:3.13-slim をダイジェスト固定（CA 証明書を含む。Python 自体は使わない）。
# codex は npm の @openai/codex@0.172.0-linux-x64（Apache-2.0）の静的リンク実行ファイルだけを、
# build.sh が sha512 で検証してから入れる。ビルドはネットワークなし。
# 実行時は AEGIS が --read-only・--cap-drop ALL・no-new-privileges・非 root・tmpfs で起動する。
FROM python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
COPY --chmod=0755 codex /usr/local/bin/codex
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/codex"]
