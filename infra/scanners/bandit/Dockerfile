# AEGIS Loop 用 Bandit 検査イメージ（ADR-017）。build.sh から管理工程で 1 回だけ作る（検査ごとには作らない）。
# 基底は AL-038 と同じ python:3.13-slim をダイジェスト固定。bandit と推移的依存は
# requirements.txt の版と sha256 で固定し、事前取得した wheel だけを索引なし・依存解決なしで導入する。
# 再現可能なビルドのため .pyc を作らず、動作確認で生じるキャッシュ（stevedore）も残さない。
FROM python@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ENV PYTHONDONTWRITEBYTECODE=1
COPY requirements.txt /tmp/aegis-bandit/requirements.txt
COPY wheels/ /tmp/aegis-bandit/wheels/
RUN python -m pip install --no-cache-dir --disable-pip-version-check --no-input \
        --no-index --find-links /tmp/aegis-bandit/wheels \
        --require-hashes --only-binary :all: --no-deps --no-compile \
        -r /tmp/aegis-bandit/requirements.txt \
    && rm -rf /tmp/aegis-bandit \
    && python -m bandit --version \
    && rm -rf /root/.cache
USER 65534:65534
ENTRYPOINT ["python", "-I", "-m", "bandit"]
