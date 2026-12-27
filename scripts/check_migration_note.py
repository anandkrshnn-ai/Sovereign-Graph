#!/usr/bin/env python3
"""Require a migration note when an ontology impact report contains breaking changes.

Policy half of the ontology PR gate (.github/workflows/ontology-pr.yml, scripts/pr-check.sh):
the impact report says *whether* a change is breaking; this decides whether the PR may proceed.

    check_migration_note.py --report impact.md [--body-file pr-body.md]

The PR description is read from --body-file, else from the PR_BODY environment variable. Pass it
through the environment in CI; never interpolate it into a shell command.

Exit codes
    0  not breaking (the report is informational), or breaking with a migration note
    1  breaking, and the PR description has no usable "Migration note" section
    2  the impact report or body file could not be read, or the report is empty (never a pass)

A usable note is a "## Migration note" (or "###") section of at least MIN_NOTE_CHARS non-space
characters after HTML comments are removed, so the untouched PR template does not count. This
checks that a note exists, not that it is right; reading the content is a human reviewer's job (CODEOWNERS is advisory).
Standard library only, so CI needs no install step for it.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path
from typing import Optional

MIN_NOTE_CHARS = 20

# Same pattern the workflow used to detect a breaking report ("... · **2 breaking** · ...").
_BREAKING = re.compile(r"\*\*[1-9][0-9]* breaking\*\*")
_COMMENT = re.compile(r"<!--.*?-->", re.S)
_HEADING = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.*?)[ \t]*#*[ \t]*$")
_NOTE_TITLE = re.compile(r"^migration\s+note\s*:?$", re.I)


def is_breaking(report: str) -> bool:
    return bool(_BREAKING.search(report))


def migration_note(body: Optional[str]) -> str:
    """Text of the "Migration note" section, or "" if there is none."""
    if not body:
        return ""
    collected: list[str] = []
    collecting = False
    for line in _COMMENT.sub("", body).splitlines():
        heading = _HEADING.match(line)
        if heading:
            if collecting:
                break
            level, title = len(heading.group(1)), heading.group(2).strip()
            collecting = level in (2, 3) and bool(_NOTE_TITLE.match(title))
            continue
        if collecting:
            collected.append(line)
    return "\n".join(collected).strip()


def has_migration_note(body: Optional[str]) -> bool:
    return len(re.sub(r"\s+", "", migration_note(body))) >= MIN_NOTE_CHARS


def _error(message: str) -> None:
    prefix = "::error::" if os.environ.get("GITHUB_ACTIONS") == "true" else "error: "
    print(prefix + message, file=sys.stderr)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--report", required=True, help="impact report (markdown) from `sovereign_okf.cli impact`")
    parser.add_argument("--body-file", default=None, help="file holding the PR description (default: $PR_BODY)")
    args = parser.parse_args(argv)

    try:
        report = Path(args.report).read_text(encoding="utf-8")
        body = Path(args.body_file).read_text(encoding="utf-8") if args.body_file else os.environ.get("PR_BODY", "")
    except OSError as exc:
        _error(f"cannot read input: {exc}")
        return 2
    if not report.strip():
        _error(f"impact report {args.report} is empty; refusing to treat that as a pass")
        return 2

    if not is_breaking(report):
        print("Ontology change is not breaking; the impact report is informational and no migration note is required.")
        return 0
    if has_migration_note(body):
        print(
            "Breaking ontology change with a migration note: allowed. The note's content is not checked here; "
            "a human reviewer should read it (CODEOWNERS is advisory)."
        )
        return 0
    _error(
        "Breaking ontology change without a migration note. Add a '## Migration note' section to the pull "
        f"request description (at least {MIN_NOTE_CHARS} characters saying who is affected and how they "
        "migrate), or revert the breaking change. The impact report lists the affected concepts."
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
