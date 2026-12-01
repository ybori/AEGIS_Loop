"""rules v2 の陽性ケース: Django（合成。実行しない）。"""
from django.db.models.expressions import RawSQL
from django.http import FileResponse, HttpResponse, HttpResponseRedirect
from django.shortcuts import redirect
from django.template import Template
from django.utils.html import format_html
from django.utils.safestring import mark_safe


def login_done(request):
    return HttpResponseRedirect(request.GET["next"])


def logout_done(request):
    return redirect(request.POST.get("return_to"))


def search(request):
    term = request.GET.get("q", "")
    return HttpResponse("<p>Results for " + term + "</p>")


def note(request, user):
    return mark_safe("<i>%s</i>" % user.nickname)


def link(request, url):
    return format_html(f"<a href='{url}'>open</a>")


def attachment(request):
    return FileResponse(open("/srv/media/" + request.GET["f"], "rb"))


def report(request, qs):
    return qs.annotate(v=RawSQL("SELECT score FROM t WHERE id = %s" % request.GET["id"], ()))


def preview(request):
    return Template(request.POST["body"])
