"""API アプリケーション生成。

AL-005 で認証・CSRF・Origin 検証を入れるまで、エンドポイントは公開しない。
OpenAPI/ドキュメント UI も既定で無効にする（詳細情報の露出を避ける）。
"""

from fastapi import FastAPI


def create_app() -> FastAPI:
    return FastAPI(
        title="AEGIS Loop",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
