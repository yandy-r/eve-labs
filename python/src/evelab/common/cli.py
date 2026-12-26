"""Command line plumbing shared by the tool CLIs.

Command splitting, the common options, JSON output and the injectable
:class:`Runtime`. Tool-specific commands and options stay in each tool's ``cli``.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import IO, NamedTuple

from . import hostenv

__all__ = ["CommonGroups", "Runtime", "common_args", "emit_json", "split_command"]


@dataclass
class Runtime:
    """Streams and host probe roots; tests inject fakes (never the real /proc)."""

    stdin: IO[str] | None = None
    stdout: IO[str] | None = None
    stderr: IO[str] | None = None
    env: Mapping[str, str] | None = None
    interactive: bool | None = None
    proc: Path = hostenv.PROC
    tmp_root: Path = hostenv.UNETLAB_TMP
    docker_names: Callable[[], Iterable[str]] = hostenv.docker_container_names


class CommonGroups(NamedTuple):
    """Argument groups a tool adds its own options to (``inputs`` starts empty)."""

    inputs: argparse._ArgumentGroup
    behaviour: argparse._ArgumentGroup
    output: argparse._ArgumentGroup


def common_args(
    parser: argparse.ArgumentParser, *, yes_help: str, strict_help: str
) -> CommonGroups:
    """Add the LAB positional and the options every tool has.

    ``--help`` lists groups in creation order: groups a tool creates itself come
    after these.
    """
    parser.add_argument("labs", nargs="*", metavar="LAB", help=argparse.SUPPRESS)
    selection = parser.add_argument_group("selection")
    selection.add_argument(
        "--lab",
        action="append",
        default=[],
        metavar="PATH|SUBSTRING",
        help="lab file or unique substring of its path (repeatable)",
    )
    selection.add_argument("--all", action="store_true", help="every tracked lab")
    selection.add_argument(
        "--root", type=Path, help="repository root (default: git top)"
    )
    inputs = parser.add_argument_group("inputs")
    behaviour = parser.add_argument_group("behaviour")
    behaviour.add_argument("--dry-run", action="store_true", help="never write")
    behaviour.add_argument("-y", "--yes", action="store_true", help=yes_help)
    behaviour.add_argument(
        "--non-interactive", action="store_true", help="never prompt"
    )
    behaviour.add_argument("--strict", action="store_true", help=strict_help)
    output = parser.add_argument_group("output")
    output.add_argument("--json", action="store_true")
    output.add_argument("--no-color", action="store_true")
    output.add_argument("-v", "--verbose", action="count", default=0)
    output.add_argument("-q", "--quiet", action="store_true")
    return CommonGroups(inputs, behaviour, output)


def split_command(
    argv: list[str], commands: Collection[str], aliases: Mapping[str, str]
) -> tuple[str, list[str]]:
    """``(command, remaining argv)``; ``run`` when the first word is no command."""
    for i, tok in enumerate(argv):
        if tok.startswith("-"):
            continue
        if tok in commands:
            return aliases.get(tok, tok), argv[:i] + argv[i + 1 :]
        break
    return "run", argv


def emit_json(
    rt: Runtime,
    data: object,
    *,
    ensure_ascii: bool = True,
    default: Callable[[object], object] | None = None,
) -> None:
    """Write ``data`` as indented JSON to the runtime's stdout."""
    out = rt.stdout if rt.stdout is not None else sys.stdout
    text = json.dumps(data, indent=2, ensure_ascii=ensure_ascii, default=default)
    out.write(text + "\n")
    out.flush()
