"""rules v2 で検出してはならない書き方: Django ほか（合成。実行しない）。"""
import os

from Crypto.Cipher import AES
from django.http import HttpResponse, HttpResponseRedirect, JsonResponse
from django.shortcuts import redirect, render
from django.template import Template
from django.urls import reverse
from django.utils.html import escape, format_html
from django.utils.safestring import mark_safe

SESSION_COOKIE_HTTPONLY = True
DEBUG = os.environ.get("DEBUG") == "1"
SETTINGS = {"DEBUG": False, "SESSION_COOKIE_SECURE": True}
API_TOKEN = os.environ.get("API_TOKEN", "")
DB_PASSWORD = os.getenv("DB_PASSWORD")


def login_done(request):
    return HttpResponseRedirect(reverse("home"))


def logout_done(request):
    return redirect("/")


def search(request):
    term = request.GET.get("q", "")
    return HttpResponse("<p>Results for " + escape(term) + "</p>")


def search_page(request):
    return render(request, "search.html", {"q": request.GET.get("q")})


def api(request):
    return JsonResponse({"q": request.GET.get("q")})


def api_text(request):
    return HttpResponse(request.GET.get("q", ""), content_type="text/plain")


def note(request, user):
    return format_html("<i>{}</i>", user.nickname)


def banner(request):
    return mark_safe("<b>Maintenance tonight</b>")


def preview(request):
    return Template("<p>{{ body }}</p>")


def crypto(key, nonce):
    return AES.new(key, AES.MODE_GCM, nonce=nonce)
