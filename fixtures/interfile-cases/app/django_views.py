# 合成フィクスチャ（ADR-019）。Django / DRF の入口から別ファイルの補助関数へ渡す流れ。実行しない。
from django.db import connection
from django.http import HttpResponse, HttpResponseRedirect
from django.utils.http import url_has_allowed_host_and_scheme
from rest_framework.views import APIView

from app import helpers


def search(request):
    name = request.GET.get("name", "")
    rows = helpers.find_user(connection.cursor(), name)
    return HttpResponse(str(rows))


def search_bound(request):
    rows = helpers.find_user_bound(connection.cursor(), request.GET.get("name", ""))
    return HttpResponse(str(rows))


def login_done(request):
    target = request.POST.get("next", "/")
    if url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}):
        return HttpResponseRedirect(target)
    return HttpResponseRedirect("/")


def preview(request):
    return HttpResponse(helpers.render(request.POST["template"]))


class ImportView(APIView):
    def post(self, request):
        return HttpResponse(str(helpers.restore(request.body)))

    def put(self, request):
        return HttpResponse(str(helpers.parse_config(request.data["config"])))

    def patch(self, request):
        return HttpResponse(str(helpers.parse_config_safe(request.data["config"])))


def bounce(request):
    return HttpResponseRedirect(request.GET.get("to", "/"))
