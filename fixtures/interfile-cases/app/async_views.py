# 合成フィクスチャ（ADR-019）。aiohttp / FastAPI の入口から別ファイルの補助関数へ渡す流れ。実行しない。
from aiohttp import web
from fastapi import FastAPI

from app import helpers

api = FastAPI()


async def lookup(request):
    host = request.match_info["host"]
    return web.Response(text=helpers.run_cmd("nslookup " + host))


async def upload(request):
    data = await request.post()
    return web.Response(text=helpers.read_doc(data["name"]))


@api.get("/proxy")
def proxy(url: str):
    return helpers.fetch(url)


@api.get("/static")
def static():
    return helpers.fetch("https://example.invalid/status")
