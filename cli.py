"""Command-line interface for gmsa-guard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .audit import audit_inventory
from .detect import detect_events
from .report import audit_to_markdown, detection_to_markdown, to_json


def _load_json(path: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SystemExit(f"Input file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Invalid JSON in {path}: {exc}") from exc


def _write(text: str, path: str | None) -> None:
    if path:
        Path(path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _audit(args: argparse.Namespace) -> int:
    document = _load_json(args.input)
    if not isinstance(document, dict):
        raise SystemExit("Inventory root must be a JSON object")
    report = audit_inventory(document, args.rotation_threshold_days)
    _write(audit_to_markdown(report) if args.format == "markdown" else to_json(report), args.output)
    return 0


def _detect(args: argparse.Namespace) -> int:
    events: list[dict[str, Any]] = []
    try:
        for line_number, line in enumerate(Path(args.input).read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SystemExit(f"Invalid JSON on line {line_number}: {exc}") from exc
            if not isinstance(event, dict):
                raise SystemExit(f"Event on line {line_number} must be a JSON object")
            events.append(event)
    except FileNotFoundError as exc:
        raise SystemExit(f"Input file not found: {args.input}") from exc
    report = detect_events(events, args.approved_actor)
    _write(detection_to_markdown(report) if args.format == "markdown" else to_json(report), args.output)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gmsa-guard", description="Defensive, metadata-only gMSA auditing and event detection")
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit = subparsers.add_parser("audit-json", help="Audit a metadata-only gMSA inventory JSON file")
    audit.add_argument("input", help="Path to inventory JSON")
    audit.add_argument("-o", "--output", help="Write the report to this path instead of stdout")
    audit.add_argument("--format", choices=("json", "markdown"), default="markdown")
    audit.add_argument("--rotation-threshold-days", type=int, default=30)
    audit.set_defaults(handler=_audit)

    detect = subparsers.add_parser("detect-events", help="Detect suspicious changes from normalized Windows event JSONL")
    detect.add_argument("input", help="Path to JSONL event file")
    detect.add_argument("-o", "--output", help="Write the report to this path instead of stdout")
    detect.add_argument("--format", choices=("json", "markdown"), default="markdown")
    detect.add_argument("--approved-actor", action="append", default=[], help="Actor allowed to make approved directory changes; repeat as needed")
    detect.set_defaults(handler=_detect)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
