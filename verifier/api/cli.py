from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from verifier.api.dispatcher import dispatch_request


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="JSON interface for the verifier")
    parser.add_argument("json_input", help="input formatted with json")
    parser.add_argument("--output", type=str, help="output file location")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    payload = json.loads(Path(args.json_input).read_text(encoding="utf-8"))

    try:
        message = dispatch_request(payload)
    except Exception:
        message = "Internal verifier error"

    if args.output:
        Path(args.output).write_text(message, encoding="utf-8")
    else:
        print(message)

    return 0
