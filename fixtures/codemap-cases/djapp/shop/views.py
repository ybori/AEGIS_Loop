from django.db import connection
from django.http import HttpResponse
from django.views import View
from rest_framework import viewsets
from rest_framework.decorators import action

from .models import Item


def search(request):  # MARK:dj-search
    q = request.GET.get("q", "")
    with connection.cursor() as cur:
        cur.execute("SELECT * FROM item WHERE name = '%s'" % q)  # MARK:dj-sql
        return HttpResponse(str(cur.fetchall()))


def legacy(req_obj):  # MARK:dj-legacy
    return HttpResponse(Item.objects.raw("SELECT 1"))  # MARK:dj-raw


class ItemView(View):
    def get(self, request):  # MARK:dj-classview
        return HttpResponse("ok")

    def helper(self):
        return 1


class ItemViewSet(viewsets.ModelViewSet):
    def list(self, request):  # MARK:drf-list
        return HttpResponse("[]")

    @action(detail=True, methods=["post"])
    def export(self, request, pk=None):  # MARK:drf-action
        return HttpResponse(pk)
