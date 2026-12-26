"""Shared CLI plumbing: command splitting, common options, JSON output."""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import unittest
from pathlib import Path

from evelab.common.cli import Runtime, common_args, emit_json, split_command

COMMANDS = ("run", "scan", "list")
ALIASES = {"list": "scan"}


class SplitCommandTest(unittest.TestCase):
    def check(self, argv: list[str], want: tuple[str, list[str]]) -> None:
        self.assertEqual(split_command(argv, COMMANDS, ALIASES), want)

    def test_command_alias_and_default(self) -> None:
        self.check(["scan", "x"], ("scan", ["x"]))
        self.check(["-v", "list"], ("scan", ["-v"]))
        self.check([], ("run", []))

    def test_only_the_first_word_can_be_a_command(self) -> None:
        self.check(["mylab", "scan"], ("run", ["mylab", "scan"]))


class CommonArgsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = argparse.ArgumentParser(prog="t")
        self.groups = common_args(
            self.parser, yes_help="YES-HELP", strict_help="STRICT-HELP"
        )

    def test_defaults(self) -> None:
        self.assertEqual(
            vars(self.parser.parse_args([])),
            {
                "labs": [],
                "lab": [],
                "all": False,
                "root": None,
                "dry_run": False,
                "yes": False,
                "non_interactive": False,
                "strict": False,
                "json": False,
                "no_color": False,
                "verbose": 0,
                "quiet": False,
            },
        )

    def test_values(self) -> None:
        args = self.parser.parse_args(
            ["a", "--lab", "b", "--lab", "c", "--root", "/r", "-y", "-vv", "-q"]
        )
        self.assertEqual((args.labs, args.lab), (["a"], ["b", "c"]))
        self.assertEqual(args.root, Path("/r"))
        self.assertEqual((args.yes, args.verbose, args.quiet), (True, 2, True))

    def test_tool_options_extend_the_groups(self) -> None:
        self.groups.inputs.add_argument("--profile")
        self.groups.behaviour.add_argument("--latest", action="store_true")
        text = self.parser.format_help().partition("selection:")[2]
        order = ["inputs:", "--profile", "behaviour:", "YES-HELP"]
        order += ["STRICT-HELP", "--latest", "output:"]
        found = [text.index(s) for s in order]
        self.assertEqual(found, sorted(found))


class EmitJsonTest(unittest.TestCase):
    def test_defaults_escape_and_reject_unknown_types(self) -> None:
        out = io.StringIO()
        emit_json(Runtime(stdout=out), {"b": "é", "a": 1})
        self.assertEqual(out.getvalue(), '{\n  "b": "\\u00e9",\n  "a": 1\n}\n')
        with self.assertRaises(TypeError):
            emit_json(Runtime(stdout=out), Path("/x"))

    def test_options(self) -> None:
        out = io.StringIO()
        emit_json(
            Runtime(stdout=out), ["é", Path("/x")], ensure_ascii=False, default=str
        )
        self.assertIn("é", out.getvalue())
        self.assertEqual(json.loads(out.getvalue()), ["é", "/x"])

    def test_falls_back_to_sys_stdout(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            emit_json(Runtime(), [])
        self.assertEqual(out.getvalue(), "[]\n")


if __name__ == "__main__":
    unittest.main()
