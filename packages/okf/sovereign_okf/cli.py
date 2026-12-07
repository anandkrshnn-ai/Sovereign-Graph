"""Command line: `python -m sovereign_okf <command>`.

    compile --bundle demo/bundles/acme_retail --out build/acme.ttl
    impact  --new demo/bundles/acme_retail --base HEAD
    impact  --old old/ --new new/ --format json

``impact --base <rev>`` reads the previous version straight out of git, which is
what a CI job wants: the PR's base revision against the working tree.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Optional

from .compile import compile_bundle
from .impact import diff_bundles
from .loader import Bundle, load_bundle
from .shapes import validate as validate_shapes
from .store import GraphStoreClient, RdfLibStore, ShapeValidationError, graph_store_auth, sync


def _git(root: Path, *args: str) -> str:
    try:
        return subprocess.run(["git", "-C", str(root), *args], check=True,
                              capture_output=True, text=True).stdout
    except FileNotFoundError:
        raise SystemExit("git is not available on PATH") from None
    except subprocess.CalledProcessError as exc:
        err = (exc.stderr or exc.stdout or str(exc)).strip()
        raise SystemExit(f"git {' '.join(args)} failed: {err}") from exc


def _repo_root(start: Path) -> Path:
    """Find the git toplevel, walking up from ``start`` and then cwd."""
    seen: set[Path] = set()
    candidates: list[Path] = []
    if start.exists():
        candidates.append(start)
    candidates.extend(parent for parent in start.parents if parent.exists())
    cwd = Path.cwd()
    if cwd not in candidates:
        candidates.append(cwd)
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        try:
            return Path(_git(resolved, "rev-parse", "--show-toplevel").strip())
        except SystemExit:
            continue
    raise SystemExit(f"not a git repository (looked from {start})")


def load_bundle_at_rev(bundle_path: Path, rev: str) -> Bundle:
    """Materialise a bundle as it existed at ``rev`` and load it.

    If the path has no OKF concepts at ``rev`` (a new bundle, or the path was
    not yet in the tree), an empty bundle is returned so the impact report can
    describe the additions instead of aborting.
    """
    bundle_path = bundle_path.resolve()
    lookup = bundle_path if bundle_path.exists() else bundle_path.parent
    repo = _repo_root(lookup)
    try:
        prefix = bundle_path.relative_to(repo).as_posix()
    except ValueError:
        prefix = "."
    paths = [p for p in _git(repo, "ls-tree", "-r", "--name-only", rev, "--", prefix).splitlines()
             if p.endswith(".md")]
    if not paths:
        print(f"note: no OKF concepts at {rev}:{prefix}; treating as an empty bundle",
              file=sys.stderr)
        return Bundle(root=bundle_path)
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / bundle_path.name
        for path in paths:
            rel = Path(path).relative_to(prefix)
            dest = target / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(_git(repo, "show", f"{rev}:{path}"), encoding="utf-8")
        return load_bundle(target)


def cmd_compile(args: argparse.Namespace) -> int:
    bundle = load_bundle(args.bundle)
    turtle = compile_bundle(bundle, bundle_name=args.name)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(turtle, encoding="utf-8")
        print(f"{len(bundle)} concepts -> {out} ({len(turtle.splitlines())} lines, "
              f"fingerprint {bundle.fingerprint()[:12]})")
    else:
        sys.stdout.write(turtle)
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    bundle = load_bundle(args.bundle)
    result = validate_shapes(compile_bundle(bundle))
    status = "conforms" if result.conforms else f"{result.violations} violation(s)"
    print(f"{len(bundle)} concepts: {status}")
    if not result.conforms:
        print(result.report_text)
    return 0 if result.conforms else 1


def cmd_sync(args: argparse.Namespace) -> int:
    bundle = load_bundle(args.bundle)
    store = RdfLibStore(args.path)
    if args.store == "fuseki":
        if not args.url:
            raise SystemExit("sync --store fuseki needs --url (the Graph Store endpoint)")
        try:
            auth = graph_store_auth(args.user, args.password)
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        store = GraphStoreClient(args.url, auth=auth)
    try:
        result = sync(bundle, store, graph=args.graph, force=args.force, validate=not args.skip_validate)
    except ShapeValidationError as exc:
        print(f"refused    : {exc.violations} SHACL violation(s); nothing was published", file=sys.stderr)
        print(exc.report_text, file=sys.stderr)
        print("run `sovereign-okf validate --bundle ...` for the same report", file=sys.stderr)
        return 1
    except Exception as exc:  # store unreachable, HTTP error from the Graph Store endpoint, ...
        name = type(exc).__name__
        if name.startswith(("HTTP", "Connect", "Timeout", "Request")) or isinstance(exc, OSError):
            print(f"error      : could not publish to the store ({name}: {exc})", file=sys.stderr)
            return 2
        raise
    print(f"graph      : {result.graph}")
    print(f"fingerprint: {result.fingerprint[:16]}...")
    print(f"published  : {result.published} ({result.reason})")
    print(f"validated  : {result.validated}")
    return 0


def cmd_impact(args: argparse.Namespace) -> int:
    new_path = Path(args.new)
    if new_path.exists():
        new = load_bundle(new_path)
    elif args.base:
        print(f"note: {new_path} does not exist; treating the proposed bundle as empty",
              file=sys.stderr)
        new = Bundle(root=new_path)
    else:
        raise SystemExit(f"impact --new {new_path} does not exist")
    if args.base:
        old = load_bundle_at_rev(new_path, args.base)
    elif args.old:
        old = load_bundle(args.old)
    else:
        raise SystemExit("impact needs --old <dir> or --base <git-rev>")

    report = diff_bundles(old, new)
    rendered = json.dumps(report.to_dict(), indent=2) if args.format == "json" else report.to_markdown()
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")
        print(f"impact report -> {out}")
    else:
        sys.stdout.write(rendered)

    # Exit non-zero on breaking changes so a CI job can gate the merge.
    return 1 if (report.breaking and args.fail_on_breaking) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sovereign-okf", description="Compile and audit OKF bundles.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("compile", help="render a bundle as Turtle")
    p.add_argument("--bundle", required=True)
    p.add_argument("--out", default=None, help="write to a file instead of stdout")
    p.add_argument("--name", default=None, help="bundle name used in IRIs (default: directory name)")
    p.set_defaults(func=cmd_compile)

    p = sub.add_parser("validate", help="check a bundle against the OKF SHACL shapes")
    p.add_argument("--bundle", required=True)
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("sync", help="publish a bundle to a triple store (idempotent)")
    p.add_argument("--bundle", required=True)
    p.add_argument("--graph", default=None, help="target graph IRI (default: urn:sg:<bundle>)")
    p.add_argument("--store", choices=["memory", "fuseki"], default="memory")
    p.add_argument("--path", default=None, help="memory store file (trig); persists between runs")
    p.add_argument("--url", default=None, help="Graph Store endpoint, e.g. http://localhost:3030/ds/data")
    p.add_argument("--user", default=None, help="Graph Store basic-auth user (else SOVEREIGN_STORE_USER)")
    p.add_argument("--password", default=None,
                   help="Graph Store basic-auth password (else SOVEREIGN_STORE_PASSWORD); prefer the env var")
    p.add_argument("--force", action="store_true", default=False, help="republish even if the fingerprint matches")
    p.add_argument("--skip-validate", action="store_true", default=False)
    p.set_defaults(func=cmd_sync)

    p = sub.add_parser("impact", help="report what an ontology change breaks")
    p.add_argument("--new", required=True)
    p.add_argument("--old", default=None)
    p.add_argument("--base", default=None, help="git revision to compare against, e.g. HEAD or origin/main")
    p.add_argument("--format", choices=["md", "json"], default="md")
    p.add_argument("--out", default=None)
    p.add_argument("--fail-on-breaking", action="store_true", default=False,
                   help="exit 1 when the change is breaking (for CI)")
    p.set_defaults(func=cmd_impact)
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
