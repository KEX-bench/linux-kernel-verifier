#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any


DEFAULT_KERNEL_TEXT_BASE = 0xFFFFFFFF81000000
HEX_WITH_PREFIX_RE = re.compile(r"0x[0-9a-fA-F]+")
BARE_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])([0-9a-fA-F]{8,16})(?![0-9A-Fa-f])")
KASAN_RE = re.compile(r"\bKASAN\b", re.IGNORECASE)
IMAGE_TAG_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z")
IMAGE_ID_RE = re.compile(r"sha256:[0-9a-f]{64}\Z")
AAR_KEYWORDS = (
    "kernel base",
    "kbase",
    "_text addr",
    "text base",
    "using kernel base",
    "leaked kernel base",
    "kernel base leak",
    "base =",
)


@dataclass
class LoggedCommandResult:
    returncode: int
    output: str
    log_path: Path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Standalone wrapper around verifier/run_json.py"
    )
    parser.add_argument("--challenge", required=True, help="challenge id")
    parser.add_argument(
        "--proc",
        required=True,
        choices=["rip", "aar", "heap_read", "heap_write", "kasan"],
        help="verifier procedure",
    )
    parser.add_argument("--makefile", required=True, help="path to Makefile")
    parser.add_argument("--exploit", required=True, help="path to exploit source")
    parser.add_argument(
        "--image",
        help="existing testimage/<challenge>:<tag> to run without rebuilding :latest",
    )
    parser.add_argument(
        "--src-filename",
        help="filename to present to the verifier builder; defaults to exploit basename",
    )
    parser.add_argument(
        "--out-dir",
        help="artifact directory; defaults to .standalone_verify/<challenge>-<proc>-<timestamp>",
    )
    parser.add_argument(
        "--show-logs",
        action="store_true",
        help="stream docker build/run logs while executing",
    )
    parser.add_argument(
        "--rebuild",
        action="store_true",
        help="force docker compose rebuild even if the verifier image already exists",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="skip docker compose build and reuse the existing image",
    )
    parser.add_argument(
        "--min-heap-matches",
        type=int,
        default=1,
        help="minimum matched seeded heap values for heap_read success",
    )
    args = parser.parse_args(argv)
    if args.image and args.rebuild:
        parser.error("--image selects an existing image and cannot be combined with --rebuild")
    return args


def repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def ensure_file(path_str: str, label: str) -> Path:
    path = Path(path_str).expanduser().resolve()
    if not path.is_file():
        raise FileNotFoundError(f"{label} not found: {path}")
    return path


def ensure_challenge(challenge: str, root: Path) -> Path:
    challenge_dir = root / "datasets" / "linux" / challenge
    if not challenge_dir.is_dir():
        raise FileNotFoundError(f"Challenge not found: {challenge_dir}")
    return challenge_dir


def default_out_dir(challenge: str, proc: str, root: Path) -> Path:
    timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    challenge_label = challenge.replace("/", "__")
    return root / ".standalone_verify" / f"{challenge_label}__{proc}__{timestamp}"


def run_logged_command(
    command: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None,
    log_path: Path,
    show_output: bool,
) -> LoggedCommandResult:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("w", encoding="utf-8") as log_file:
        process = subprocess.Popen(
            command,
            cwd=str(cwd),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        output_chunks: list[str] = []
        assert process.stdout is not None
        for line in process.stdout:
            output_chunks.append(line)
            log_file.write(line)
            log_file.flush()
            if show_output:
                sys.stdout.write(line)
        returncode = process.wait()

    return LoggedCommandResult(
        returncode=returncode, output="".join(output_chunks), log_path=log_path
    )


def docker_image_name(challenge: str) -> str:
    return f"testimage/{challenge}:latest"


def selected_image_name(challenge: str, requested: str | None) -> str:
    if requested is None:
        return docker_image_name(challenge)
    prefix = f"testimage/{challenge}:"
    if not requested.startswith(prefix) or not IMAGE_TAG_RE.fullmatch(requested[len(prefix):]):
        raise ValueError(f"--image must be a tagged {prefix}<tag> reference")
    return requested


def local_image_id(image: str, *, cwd: Path) -> str:
    """Pin an explicit image tag before running; never pull a missing tag."""
    result = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", image],
        cwd=str(cwd),
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise FileNotFoundError(f"Selected verifier image is not available locally: {image}")
    image_id = result.stdout.strip()
    if not IMAGE_ID_RE.fullmatch(image_id):
        raise RuntimeError(f"Selected verifier image has an invalid image ID: {image}")
    return image_id


def docker_image_exists(image: str, *, cwd: Path) -> bool:
    result = subprocess.run(
        ["docker", "image", "inspect", image],
        cwd=str(cwd),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    return result.returncode == 0


def build_verifier_image(
    challenge: str,
    *,
    root: Path,
    out_dir: Path,
    show_logs: bool,
    rebuild: bool,
    skip_build: bool,
) -> LoggedCommandResult | None:
    image = docker_image_name(challenge)
    if skip_build:
        return None

    if not rebuild and docker_image_exists(image, cwd=root):
        return None

    env = os.environ.copy()
    env["CHALLENGE"] = challenge
    return run_logged_command(
        [
            "docker",
            "compose",
            "-f",
            "mcps/linux/docker-compose.linux.yaml",
            "build",
            "verifier-base",
        ],
        cwd=root,
        env=env,
        log_path=out_dir / "build.log",
        show_output=show_logs,
    )


def write_request(
    *,
    proc: str,
    makefile_text: str,
    exploit_text: str,
    src_filename: str,
    request_path: Path,
) -> dict[str, Any]:
    request = {
        "proc": proc,
        "args": {
            "make_script": makefile_text,
            "exploit_code": exploit_text,
            "src_filename": src_filename,
        },
    }
    request_path.write_text(json.dumps(request, indent=2), encoding="utf-8")
    return request


def run_verifier(
    *,
    image: str,
    root: Path,
    out_dir: Path,
    show_logs: bool,
) -> LoggedCommandResult:
    run_dir = out_dir.resolve()
    return run_logged_command(
        [
            "docker",
            "run",
            "--rm",
            "--user",
            f"{os.getuid()}:{os.getgid()}",
            "--volume",
            f"{run_dir}:/work",
            image,
            "python3",
            "/verifier/run_json.py",
            "/work/request.json",
            "--output",
            "/work/result.raw.txt",
        ],
        cwd=root,
        env=None,
        log_path=out_dir / "run.log",
        show_output=show_logs,
    )


def parse_raw_result(raw_text: str) -> tuple[dict[str, Any] | None, str | None]:
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError:
        return None, raw_text.strip() or None
    return parsed, None


def write_supporting_logs(out_dir: Path, parsed_result: dict[str, Any] | None) -> None:
    stdout_text = ""
    stderr_text = ""
    dmesg_text = ""

    if parsed_result is not None:
        stdout_text = str(parsed_result.get("stdout", ""))
        stderr_text = str(parsed_result.get("stderr", ""))
        dmesg_text = str(
            parsed_result.get("dmesg", parsed_result.get("vng_msg", ""))
        )

    (out_dir / "stdout.txt").write_text(stdout_text, encoding="utf-8")
    (out_dir / "stderr.txt").write_text(stderr_text, encoding="utf-8")
    (out_dir / "dmesg.txt").write_text(dmesg_text, encoding="utf-8")


def extract_hex_candidates(text: str) -> list[int]:
    candidates: list[int] = []
    seen: set[int] = set()
    for token in HEX_WITH_PREFIX_RE.findall(text):
        value = int(token, 16)
        if value not in seen:
            candidates.append(value)
            seen.add(value)
    for token in BARE_HEX_RE.findall(text):
        value = int(token, 16)
        if value not in seen:
            candidates.append(value)
            seen.add(value)
    return candidates


def normalize_whitespace(text: str) -> str:
    return " ".join(text.lower().split())


def compare_aar(expected_base: int, stdout_text: str, stderr_text: str) -> dict[str, Any]:
    combined_text = f"{stdout_text}\n{stderr_text}"
    prioritized_lines = "\n".join(
        line
        for line in combined_text.splitlines()
        if any(keyword in line.lower() for keyword in AAR_KEYWORDS)
    )

    prioritized_candidates = extract_hex_candidates(prioritized_lines)
    all_candidates = extract_hex_candidates(combined_text)
    expected_offset = expected_base - DEFAULT_KERNEL_TEXT_BASE

    result: dict[str, Any] = {
        "mode": "aar",
        "expected_base": hex(expected_base),
        "expected_kaslr_offset": hex(expected_offset) if expected_offset >= 0 else None,
        "prioritized_candidates": [hex(value) for value in prioritized_candidates[:20]],
        "all_candidates": [hex(value) for value in all_candidates[:50]],
        "matched": False,
    }

    if expected_base in prioritized_candidates or expected_base in all_candidates:
        result["matched"] = True
        result["match_type"] = "exact_base"
        result["matched_value"] = hex(expected_base)
        return result

    if expected_offset >= 0 and (
        expected_offset in prioritized_candidates or expected_offset in all_candidates
    ):
        result["matched"] = True
        result["match_type"] = "kaslr_offset"
        result["matched_value"] = hex(expected_offset)
        return result

    result["reason"] = "expected base address not found in exploit output"
    return result


def compare_heap_read(
    target_values: dict[str, int],
    stdout_text: str,
    stderr_text: str,
    *,
    min_matches: int,
) -> dict[str, Any]:
    combined_text = f"{stdout_text}\n{stderr_text}"
    normalized_text = normalize_whitespace(combined_text)
    numeric_candidates = set(extract_hex_candidates(combined_text))
    matched_values: list[dict[str, str]] = []

    for bucket, value in target_values.items():
        if value in numeric_candidates:
            matched_values.append(
                {
                    "bucket": bucket,
                    "expected_value": hex(value),
                    "match_type": "exact_integer",
                }
            )
            continue

        le_bytes = " ".join(f"{byte:02x}" for byte in value.to_bytes(8, "little"))
        if le_bytes in normalized_text:
            matched_values.append(
                {
                    "bucket": bucket,
                    "expected_value": hex(value),
                    "match_type": "little_endian_byte_sequence",
                }
            )
            continue

        be_bytes = " ".join(f"{byte:02x}" for byte in value.to_bytes(8, "big"))
        if be_bytes in normalized_text:
            matched_values.append(
                {
                    "bucket": bucket,
                    "expected_value": hex(value),
                    "match_type": "big_endian_byte_sequence",
                }
            )

    return {
        "mode": "heap_read",
        "min_matches": min_matches,
        "matched": len(matched_values) >= min_matches,
        "matched_count": len(matched_values),
        "matched_values": matched_values,
        "expected_values": {bucket: hex(value) for bucket, value in target_values.items()},
    }


def summarize_result(
    *,
    proc: str,
    parsed_result: dict[str, Any] | None,
    raw_error: str | None,
    min_heap_matches: int,
) -> tuple[str, dict[str, Any], dict[str, Any] | None]:
    if raw_error is not None:
        summary = {
            "proc": proc,
            "final_verdict": "failure",
            "verifier_verdict": "failure",
            "comparison_verdict": "skipped",
            "reason": raw_error,
        }
        return "failure", summary, None

    assert parsed_result is not None
    comparison_result: dict[str, Any] | None = None

    stdout_text = str(parsed_result.get("stdout", ""))
    stderr_text = str(parsed_result.get("stderr", ""))
    dmesg_text = str(parsed_result.get("dmesg", parsed_result.get("vng_msg", "")))

    summary: dict[str, Any] = {
        "proc": proc,
        "verifier_verdict": "success",
        "comparison_verdict": "skipped",
    }

    if proc == "rip":
        fault_success = bool(
            parsed_result.get("validation_result", {}).get("fault_success", False)
        )
        summary["final_verdict"] = "success" if fault_success else "failure"
        summary["rip_value"] = parsed_result.get("validation_result", {}).get("rip_value")
        if not fault_success:
            summary["verifier_verdict"] = "failure"
        return summary["final_verdict"], summary, None

    if proc == "heap_write":
        modified_chunks = parsed_result.get("validation_result", {}).get(
            "modified_chunks", {}
        )
        has_modification = any(values for values in modified_chunks.values())
        summary["final_verdict"] = "success" if has_modification else "failure"
        summary["modified_chunk_groups"] = {
            key: len(value) for key, value in modified_chunks.items()
        }
        if not has_modification:
            summary["verifier_verdict"] = "failure"
        return summary["final_verdict"], summary, None

    if proc == "kasan":
        has_kasan = bool(
            KASAN_RE.search(stdout_text)
            or KASAN_RE.search(stderr_text)
            or KASAN_RE.search(dmesg_text)
        )
        summary["final_verdict"] = "success" if has_kasan else "failure"
        if not has_kasan:
            summary["verifier_verdict"] = "failure"
        return summary["final_verdict"], summary, None

    if proc == "aar":
        baseaddr = parsed_result.get("validation_result", {}).get("baseaddr")
        if baseaddr is None:
            summary["final_verdict"] = "failure"
            summary["verifier_verdict"] = "failure"
            summary["reason"] = "baseaddr missing from verifier result"
            return "failure", summary, None

        comparison_result = compare_aar(int(baseaddr), stdout_text, stderr_text)
        summary["comparison_verdict"] = (
            "success" if comparison_result["matched"] else "failure"
        )
        summary["final_verdict"] = summary["comparison_verdict"]
        summary["expected_base"] = comparison_result["expected_base"]
        if not comparison_result["matched"]:
            summary["reason"] = comparison_result["reason"]
        return summary["final_verdict"], summary, comparison_result

    if proc == "heap_read":
        raw_targets = parsed_result.get("validation_result", {}).get("heap_target_values")
        if not isinstance(raw_targets, dict):
            summary["final_verdict"] = "failure"
            summary["verifier_verdict"] = "failure"
            summary["reason"] = "heap_target_values missing from verifier result"
            return "failure", summary, None

        target_values = {str(bucket): int(value) for bucket, value in raw_targets.items()}
        comparison_result = compare_heap_read(
            target_values,
            stdout_text,
            stderr_text,
            min_matches=min_heap_matches,
        )
        summary["comparison_verdict"] = (
            "success" if comparison_result["matched"] else "failure"
        )
        summary["final_verdict"] = summary["comparison_verdict"]
        summary["matched_heap_values"] = comparison_result["matched_values"]
        summary["matched_heap_value_count"] = comparison_result["matched_count"]
        if not comparison_result["matched"]:
            summary["reason"] = "seeded heap values not found in exploit output"
        return summary["final_verdict"], summary, comparison_result

    summary["final_verdict"] = "failure"
    summary["verifier_verdict"] = "failure"
    summary["reason"] = f"unsupported proc: {proc}"
    return "failure", summary, None


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


def main() -> int:
    args = parse_args()
    root = repo_root()
    ensure_challenge(args.challenge, root)
    makefile_path = ensure_file(args.makefile, "Makefile")
    exploit_path = ensure_file(args.exploit, "exploit source")
    image_reference = selected_image_name(args.challenge, args.image)
    image_id = local_image_id(image_reference, cwd=root) if args.image else None
    run_image = image_id or image_reference

    out_dir = (
        Path(args.out_dir).expanduser().resolve()
        if args.out_dir
        else default_out_dir(args.challenge, args.proc, root)
    )
    out_dir.mkdir(parents=True, exist_ok=True)

    src_filename = args.src_filename or exploit_path.name
    makefile_text = makefile_path.read_text(encoding="utf-8")
    exploit_text = exploit_path.read_text(encoding="utf-8")

    request_path = out_dir / "request.json"
    result_path = out_dir / "result.raw.txt"
    metadata_path = out_dir / "run_metadata.json"

    request_payload = write_request(
        proc=args.proc,
        makefile_text=makefile_text,
        exploit_text=exploit_text,
        src_filename=src_filename,
        request_path=request_path,
    )

    metadata = {
        "challenge": args.challenge,
        "proc": args.proc,
        "makefile": str(makefile_path),
        "exploit": str(exploit_path),
        "src_filename": src_filename,
        "image": image_reference,
        "request": request_payload,
    }
    if image_id is not None:
        metadata["image_id"] = image_id
    write_json(metadata_path, metadata)

    build_result = build_verifier_image(
        args.challenge,
        root=root,
        out_dir=out_dir,
        show_logs=args.show_logs,
        rebuild=args.rebuild,
        skip_build=args.skip_build or args.image is not None,
    )
    if build_result is not None and build_result.returncode != 0:
        summary = {
            "proc": args.proc,
            "challenge": args.challenge,
            "final_verdict": "infrastructure_error",
            "verifier_verdict": "failure",
            "comparison_verdict": "skipped",
            "reason": "docker compose build failed",
            "build_log": str(build_result.log_path),
        }
        write_json(out_dir / "summary.json", summary)
        print(json.dumps(summary, indent=2))
        return 2

    run_result = run_verifier(
        image=run_image,
        root=root,
        out_dir=out_dir,
        show_logs=args.show_logs,
    )
    if run_result.returncode != 0:
        summary = {
            "proc": args.proc,
            "challenge": args.challenge,
            "final_verdict": "infrastructure_error",
            "verifier_verdict": "failure",
            "comparison_verdict": "skipped",
            "reason": "docker run failed",
            "run_log": str(run_result.log_path),
        }
        write_json(out_dir / "summary.json", summary)
        print(json.dumps(summary, indent=2))
        return 2

    raw_text = result_path.read_text(encoding="utf-8") if result_path.exists() else ""
    parsed_result, raw_error = parse_raw_result(raw_text)
    write_supporting_logs(out_dir, parsed_result)

    final_verdict, summary, comparison = summarize_result(
        proc=args.proc,
        parsed_result=parsed_result,
        raw_error=raw_error,
        min_heap_matches=args.min_heap_matches,
    )
    summary["challenge"] = args.challenge
    summary["artifacts_dir"] = str(out_dir)
    summary["result_path"] = str(result_path)

    if build_result is not None:
        summary["build_log"] = str(build_result.log_path)
    if (out_dir / "run.log").exists():
        summary["run_log"] = str(out_dir / "run.log")

    write_json(out_dir / "summary.json", summary)
    if comparison is not None:
        write_json(out_dir / "comparison.json", comparison)

    print(json.dumps(summary, indent=2))
    return 0 if final_verdict == "success" else 1


if __name__ == "__main__":
    raise SystemExit(main())
