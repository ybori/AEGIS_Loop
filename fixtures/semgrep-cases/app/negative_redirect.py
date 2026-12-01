"""オープンリダイレクト規則で検出してはならない書き方（合成。実行しない）。"""
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme

from .forms import ContractForm
from .models import Document


def save_then_redirect(request):
    form = ContractForm(request.POST)
    contract = form.save()
    return redirect(contract)


def lookup_then_redirect(request):
    doc = Document.objects.filter(title=request.GET.get("q")).first()
    return redirect(doc)


def get_or_404_then_redirect(request):
    return redirect(get_object_or_404(Document, slug=request.GET.get("slug")))


def query_appended_to_reverse(request):
    url = reverse("search")
    q = request.GET.get("q")
    url += "?q=%s" % q
    return redirect(url)


def checked_next(request):
    target = request.POST.get("next", "")
    if url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}):
        return redirect(target)
    return redirect("/")
