# AEGIS Loop 用 Opengrep 検査イメージ（ADR-019）。build.sh から管理工程で 1 回だけ作る（検査ごとには作らない）。
# 中身は、build.sh が版・sha256・cosign 署名を検証した公式リリースの静的リンク済みバイナリ 1 個だけ。
# シェル・パッケージ管理・Python は入れない（scratch）。実行は非 root（65534）。
FROM scratch
COPY --chmod=0555 opengrep /usr/local/bin/opengrep
ENV HOME=/tmp
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/opengrep"]
