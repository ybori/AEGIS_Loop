import argparse
import subprocess

import click
import typer

cli_app = typer.Typer()


def main():  # MARK:cli-main
    parser = argparse.ArgumentParser()
    parser.add_argument("target")
    args = parser.parse_args()
    run(args.target)


def run(target):
    subprocess.run(["scan", target])  # MARK:cli-subprocess


@click.command()
def clean():  # MARK:cli-click
    return None


@cli_app.command()
def sync():  # MARK:cli-typer
    return None


def started_from_main_block():  # MARK:cli-mainblock
    return None


if __name__ == "__main__":
    started_from_main_block()
