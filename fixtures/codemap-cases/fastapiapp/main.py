from fastapi import APIRouter, FastAPI

from fastapiapp import service

app = FastAPI()
router = APIRouter()


@router.post("/import")
async def import_doc(url: str):  # MARK:fa-import
    return await service.Loader().load_remote(url)


@app.websocket("/ws")
async def ws_endpoint(websocket):  # MARK:fa-ws
    return None


async def application(scope, receive, send):  # MARK:asgi
    return None
