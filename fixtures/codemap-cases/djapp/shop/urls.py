from django.urls import path, re_path

from . import views
from .views import ItemView

urlpatterns = [
    path("search/", views.search),
    re_path(r"^item/$", ItemView.as_view()),
    path("legacy/", view=views.legacy),
]
