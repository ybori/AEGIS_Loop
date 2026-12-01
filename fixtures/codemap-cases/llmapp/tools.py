import tarfile

from agents import function_tool
from langchain.tools import tool
from llama_index.core.tools import FunctionTool
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("demo")


@tool
def calculator(expression: str) -> str:  # MARK:tool-langchain
    return str(eval(expression))  # MARK:tool-eval


@mcp.tool()
def query_memory(session, user_id: str):  # MARK:tool-mcp
    stmt = f"SELECT * FROM mem WHERE user = '{user_id}'"
    return session.execute_statement(statement=stmt)  # MARK:tool-sql


@function_tool
def unpack(path: str) -> None:  # MARK:tool-openai
    with tarfile.open(path) as tf:
        tf.extractall("out")  # MARK:tool-extract


def read_doc(name: str) -> str:  # MARK:tool-registered
    with open(name) as fh:  # MARK:tool-open
        return fh.read()


doc_tool = FunctionTool.from_defaults(fn=read_doc)
