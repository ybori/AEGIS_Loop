from os import system as run_it


def run_tool(arg):
    return run_it("tool " + arg)  # MARK:wrap-system
