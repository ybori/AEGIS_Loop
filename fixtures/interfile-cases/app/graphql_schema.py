# 合成フィクスチャ（ADR-019）。GraphQL リゾルバー引数（graphene / strawberry / ariadne）から
# 別ファイルの補助関数へ渡す流れ。実行しない。
import graphene
import strawberry
from ariadne import MutationType, QueryType

from app import helpers
from app.pipeline import diagnose

query = QueryType()
mutation = MutationType()


class Query(graphene.ObjectType):
    def resolve_system_debug(self, info, arg=None):
        return helpers.run_cmd("ps {}".format(arg))

    def resolve_system_health(self, info):
        return helpers.run_cmd("uptime")

    def resolve_diagnostics(self, info, host):
        return diagnose(host)

    def resolve_listing(self, info, path):
        return helpers.run_quoted(path)


class ImportPaste(graphene.Mutation):
    class Arguments:
        url = graphene.String()

    def mutate(root, info, url):
        return helpers.fetch(url)


@strawberry.type
class StrawberryQuery:
    @strawberry.field
    def evaluate(self, expression: str) -> str:
        return str(helpers.calc(expression))


@query.field("ping")
def resolve_ping(obj, info, host):
    return helpers.run_shell(host)


@mutation.field("count")
def resolve_count(obj, info, n):
    return helpers.run_cmd("seq %d" % int(n))
