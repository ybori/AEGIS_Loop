"""AL-117: run の寿命の試験部品（docker の代役）。

本物の docker は使わない。代役のシェルスクリプトは次を真似る。
- ``run ... --name <名前> ...``: 自分の PID を ``<state>/<名前>.pid`` に書いて眠る
  （``exec sleep``）。
- ``kill <名前>``: その PID を SIGKILL で止める（本物の ``docker kill`` と同じくコンテナが終わる）。
- ``rm -f <名前>``: 0 で終わる。
- ``container inspect --format {{.State.Status}} <名前>``: 「No such container」で 1
  （残っていない）。
- ``ps -a ...``: ``<state>/ps.txt`` を出す（名前の一覧）。
- ``container inspect --format <マウントの書式> <名前...>``: ``<state>/mounts.txt`` を出す。
呼び出しは引数ごとに区切って記録する。
"""

from __future__ import annotations

from pathlib import Path

_SEP = "\x1f"
_END = "\x1e"


class KillableDocker:
    def __init__(self, tmp_path: Path, *, sleep: int = 30) -> None:
        self.state = tmp_path / "fake-docker-state"
        self.state.mkdir(parents=True, exist_ok=True)
        self.log = self.state / "calls.log"
        self.path = tmp_path / "fake-docker"
        self.path.write_text(
            "#!/bin/sh\n"
            f'STATE="{self.state}"\n'
            f'{{ for a in "$@"; do printf "%s{_SEP}" "$a"; done; printf "{_END}"; }}'
            f' >> "{self.log}"\n'
            'for a in "$@"; do last="$a"; done\n'
            'case "$1" in\n'
            "  run)\n"
            '    name=""; prev=""\n'
            '    for a in "$@"; do [ "$prev" = "--name" ] && name="$a"; prev="$a"; done\n'
            '    echo $$ > "$STATE/$name.pid"\n'
            f"    exec sleep {int(sleep)}\n"
            "    ;;\n"
            '  kill) [ -f "$STATE/$2.pid" ] && kill -9 "$(cat "$STATE/$2.pid")" 2>/dev/null;'
            " exit 0;;\n"
            '  rm) [ "$2" = "-f" ] && exit 0; exit 1;;\n'
            '  ps) cat "$STATE/ps.txt" 2>/dev/null; exit 0;;\n'
            "  container)\n"
            '    [ "$2" = inspect ] || exit 1\n'
            '    case "$4" in\n'
            '      *Mounts*) cat "$STATE/mounts.txt" 2>/dev/null; exit 0;;\n'
            "    esac\n"
            '    echo "Error response from daemon: No such container: $last" >&2; exit 1\n'
            "    ;;\n"
            "esac\nexit 2\n",
            encoding="utf-8",
        )
        self.path.chmod(0o755)

    @property
    def binary(self) -> str:
        return str(self.path)

    def set_containers(self, mounts: dict[str, list[Path]]) -> None:
        """``ps`` と マウントの ``inspect`` が返すコンテナ（名前 → マウント元）。"""

        (self.state / "ps.txt").write_text("".join(f"{n}\n" for n in mounts), encoding="utf-8")
        (self.state / "mounts.txt").write_text(
            "".join("/" + n + "".join(f"\t{p}" for p in ps) + "\n" for n, ps in mounts.items()),
            encoding="utf-8",
        )

    def calls(self) -> list[list[str]]:
        if not self.log.exists():
            return []
        return [
            rec.rstrip(_SEP).split(_SEP)
            for rec in self.log.read_text(encoding="utf-8").split(_END)
            if rec
        ]

    def stops(self) -> list[str]:
        """``kill`` された名前（順に）。"""

        return [c[1] for c in self.calls() if c and c[0] == "kill"]

    def cleanup_calls(self, name: str) -> list[list[str]]:
        """name に対する停止の呼び出し（kill・rm・状態の inspect）。"""

        return [
            c
            for c in self.calls()
            if c and c[-1] == name and c[0] in ("kill", "rm", "container") and c[0:2] != ["run"]
        ]
