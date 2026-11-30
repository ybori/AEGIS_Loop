from fastapi.testclient import TestClient

from aegis_api.main import create_app


def test_no_docs_or_openapi_exposed() -> None:
    client = TestClient(create_app())
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404
