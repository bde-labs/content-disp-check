"""Command line: content-disp-check parse | compare."""

import argparse
import json
import os
import sys
from typing import Any, Callable, Dict, List, Optional, TextIO

from .findings import Collector, Finding, escape, show
from .header import MAX_HEADER_BYTES, InputError, parse_header
from .names import READERS, check_name, check_type, compare_readers, normal_type, reader_names, select_name, suggest_name


class UsageError(Exception):
    """Bad command line (exit code 2)."""


class HelpRequested(Exception):
    """-h or --help: the help text goes to the injected stdout (exit code 0)."""


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:  # type: ignore[override]
        raise UsageError(message)

    def print_help(self, file: Optional[TextIO] = None) -> None:
        raise HelpRequested(self.format_help())


def build_parser() -> Parser:
    parser = Parser(prog="content-disp-check",
                    description="Offline RFC 6266 and RFC 8187 checker for one saved Content-Disposition header value.")
    commands = parser.add_subparsers(dest="command", parser_class=Parser)
    for command, text in (("parse", "parse the header, pick the name, check the decoded name"),
                          ("compare", "show the name three different readers pick")):
        sub = commands.add_parser(command, help=text)
        sub.add_argument("value", nargs="?", help="the header value, with or without 'Content-Disposition:'")
        sub.add_argument("--file", help="read the header value from this file (one line)")
        if command == "parse":
            sub.add_argument("--content-type", help="compare the name's extension with this media type")
        sub.add_argument("--json", action="store_true")
    return parser


def read_value(args: argparse.Namespace, opener: Callable[..., Any]) -> bytes:
    if (args.value is None) == (args.file is None):
        raise UsageError("give exactly one of VALUE or --file")
    if args.value is not None:
        try:
            data = os.fsencode(args.value)
        except UnicodeError:
            raise UsageError("VALUE cannot be read as bytes")
    else:
        try:
            with opener(args.file, "rb") as handle:
                data = handle.read(MAX_HEADER_BYTES + 3)
        except OSError:
            raise InputError("cannot read %s" % show(args.file))
        if data.endswith(b"\r\n"):
            data = data[:-2]
        elif data.endswith(b"\n"):
            data = data[:-1]
    if len(data) > MAX_HEADER_BYTES:
        raise InputError("input is longer than %d bytes" % MAX_HEADER_BYTES)
    return data


def finding_line(finding: Finding) -> str:
    return "%s %s %s: %s" % (finding.severity, finding.code, finding.where, finding.message)


def finding_dict(finding: Finding) -> Dict[str, str]:
    return {"severity": finding.severity, "code": finding.code, "where": finding.where, "message": finding.message}


def summary_lines(totals: Dict[str, int]) -> List[str]:
    lines = ["summary: %d errors, %d warnings, %d info" % (totals["error"], totals["warning"], totals["info"])]
    if not any(totals.values()):
        lines.append("no finding (this is not a statement that the name is safe)")
    return lines


def shown(value: Optional[str]) -> str:
    return show(value) if value is not None else "none"


def run_parse(data: bytes, media: Optional[str]) -> Dict[str, Any]:
    header = parse_header(data)
    selection = select_name(header)
    collector = Collector()
    collector.extend(header.findings)
    collector.extend(selection.findings)
    suggested = None
    if selection.name is not None:
        collector.extend(check_name(selection.name))
        suggested = suggest_name(selection.name)
        if media is not None:
            collector.extend(check_type(selection.name, media))
    return {
        "command": "parse",
        "parsed": header.ok,
        "disposition_type": header.disposition_type,
        "parameters": [{"index": p.index, "name": p.name, "form": p.form} for p in header.params],
        "chosen_name": selection.name,
        "chosen_from": selection.source,
        "fallback_name": selection.fallback,
        "suggested_name": suggested,
        "content_type": media,
        "findings": [finding_dict(f) for f in collector.findings()],
        "summary": collector.totals(),
    }


def parse_text(result: Dict[str, Any]) -> List[str]:
    lines = ["disposition-type: %s" % (result["disposition_type"] or "none")]
    params = ", ".join("%s (%s)" % (p["name"], p["form"]) for p in result["parameters"])
    lines.append("parameters: %s" % (params or "none"))
    if result["chosen_name"] is None:
        lines.append("chosen-name: none")
    else:
        lines.append("chosen-name: %s from %s" % (show(result["chosen_name"]), result["chosen_from"]))
    if result["fallback_name"] is not None:
        lines.append("fallback-name: %s" % show(result["fallback_name"]))
    if result["suggested_name"] is not None:
        lines.append("suggested-name: %s (a suggestion, not a guarantee)" % show(result["suggested_name"]))
    return lines


def run_compare(data: bytes) -> Dict[str, Any]:
    header = parse_header(data)
    collector = Collector()
    names: Optional[Dict[str, Optional[str]]] = None
    if header.ok:
        names = reader_names(header)
        collector.extend(compare_readers(names))
    else:
        collector.extend(header.findings)
    return {"command": "compare", "parsed": header.ok, "readers": names,
            "findings": [finding_dict(f) for f in collector.findings()], "summary": collector.totals()}


def compare_text(result: Dict[str, Any]) -> List[str]:
    if result["readers"] is None:
        return ["not compared: the header does not parse"]
    lines = ["%s: %s" % (reader, shown(result["readers"][reader])) for reader in READERS]
    lines.append("note: compare only checks whether readers agree; run parse to check the name itself")
    return lines


def main(argv: Optional[List[str]] = None, stdout: Optional[TextIO] = None,
         stderr: Optional[TextIO] = None, opener: Callable[..., Any] = open) -> int:
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    try:
        args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)
        if args.command is None:
            raise UsageError("choose a command: parse or compare")
        media = None
        if getattr(args, "content_type", None) is not None:
            media = normal_type(args.content_type)
            if media is None:
                raise UsageError("--content-type must look like type/subtype")
        data = read_value(args, opener)
        if args.command == "parse":
            result = run_parse(data, media)
            lines = parse_text(result)
        else:
            result = run_compare(data)
            lines = compare_text(result)
    except HelpRequested as help_text:
        out.write(str(help_text))
        return 0
    except UsageError as problem:
        err.write("content-disp-check: usage error: %s\n" % escape(str(problem)))
        return 2
    except InputError as problem:
        err.write("content-disp-check: input error: %s\n" % problem)  # built with show() or fixed text
        return 2
    if args.json:
        out.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    else:
        lines.extend(finding_line(Finding(**f)) for f in result["findings"])
        lines.extend(summary_lines(result["summary"]))
        out.write("\n".join(lines) + "\n")
    return 1 if result["summary"]["error"] else 0


if __name__ == "__main__":
    sys.exit(main())
