import os

import graphene
import strawberry
from ariadne import QueryType

query = QueryType()


class Query(graphene.ObjectType):
    def resolve_debug(self, info, cmd):  # MARK:gql-resolve
        return os.popen(cmd).read()  # MARK:gql-popen


class CreateUser(graphene.Mutation):
    def mutate(self, info, name):  # MARK:gql-mutate
        return name


@query.field("hello")
def resolve_hello(_, info, name):  # MARK:gql-ariadne
    return eval(name)  # MARK:gql-eval


@strawberry.type
class SQuery:
    @strawberry.field
    def item(self, key: str) -> str:  # MARK:gql-strawberry
        return key
