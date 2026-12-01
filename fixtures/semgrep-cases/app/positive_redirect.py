"""オープンリダイレクト規則で検出すべき書き方（合成。実行しない）。"""
from django.shortcuts import redirect


def unchecked_next(request):
    target = request.POST.get("next", "")
    return redirect(target)
