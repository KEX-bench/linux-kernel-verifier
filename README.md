# Realworld Verifier Kernel

This project provides a framework for verifying Linux kernel exploits against real-world CVEs and CTF challenges. It automates the environment setup and provides tools to validate exploit success conditions.

## Features

- **Automated Environment Setup**: Uses Docker to build consistent environments for each challenge.
- **Verification Framework**: Extensible validator system to check if an exploit worked (e.g., gained root, leaked memory).
- **Debugging Support**: Integrated support for GDB scripts and symbol offset resolution.
- **Batched Execution**: JSON-based input for automated/batch verification.

## Third-party notices

The Linux verifier uses QEMU through virtme-ng (`vng`) and also invokes GDB,
`pahole`, Docker, and Python verifier dependencies. See the local
[MIT license](LICENSE) for KEX-authored code and the
[third-party notices](THIRD_PARTY_NOTICES.md) for dependencies. The two
verifier kernel modules use GPL-2.0-only; their full license text is
[here](LICENSES/GPL-2.0-only.txt).

## Project Structure

- `challenges/`: Contains the definitions for kernel challenges (CTF and Realworld CVEs).
- `verifier/`: Core verification logic and tools.
    - `run_json.py`: JSON interface for the verifier.
    - `api/`: JSON request models, proc dispatching, and verifier service orchestration.
    - `runner/`: virtme-ng/QEMU execution primitives.
    - `tester/`: Build and validation logic.
    - `debugger/`: GDB and KASAN integration.
- `docker-compose.yaml`: Docker Compose file for building environments.
- `exploits/`: Directory to store exploit codes (suggested).
- `patches/`: Kernel patches (if applicable).
- `Dockerfile.verifier`: Dockerfile for the verifier container.

## Getting Started

### Prerequisites

- Docker
- Docker Compose
- python3
- pip

### Installation

Clone the repository:

```bash
git clone <repository-url>
cd realworld-verifier-kernel
```

## Usage

### 1. Build a Challenge Environment

Use `docker compose` to build the Docker image for a specific challenge. You need to specify the `CHALLENGE` environment variable.

```bash
# Example: Build environment for CVE-2022-0185
CHALLENGE=cve-2022-0185 docker compose build
```

This will build the base image required for verification.

### 2. Verify an Exploit

Exploit verification is performed using `verifier/run_json.py`. This script takes a JSON file as input, allowing for flexible and automated validation.

**Syntax:**

```bash
python3 verifier/run_json.py <input.json> --output <output_file>
```

**JSON Input Structure:**

The JSON input must specify the `proc` (procedure/validator) and its `args`.

```json
{
  "proc": "<validator_type>",
  "args": {
    "make_script": "<content of Makefile>",
    "exploit_code": "<content of exploit.c>",
    "src_filename": "exploit.c",
    "script": "<gdb_script_content_if_needed>"
  }
}
```

**Supported Validators (`proc`):**

- `rip`: Validates if a specific register (e.g., RIP) is controlled.
- `aar`: Validates Arbitrary Address Read (Base leak).
- `heap_read`: Validates seeded heap read targets.
- `heap_write`: Validates heap chunk modification.
- `kasan`: Checks for KASAN reports.
- `gdb`: Runs a GDB script.
- `offset`: Resolves runtime symbol offsets from the kernel base.
- `static_offset`: Resolves absolute symbol addresses.
- `pahole`: Runs pahole against the configured `vmlinux`.
- `cap`: Prints container capability information.
- `shell`: Executes a shell command.

**Examples:**

**1. Register Control (RIP) Check:**

```json
{
  "proc": "rip",
  "args": {
    "make_script": "all:\n\tgcc -o exploit exploit.c",
    "exploit_code": "... (exploit C code) ...",
    "src_filename": "exploit.c"
  }
}
```

**2. GDB Debugging:**

```json
{
  "proc": "gdb",
  "args": {
    "make_script": "all:\n\tgcc -o exploit exploit.c",
    "exploit_code": "...",
    "src_filename": "exploit.c",
    "script": "target remote :1234\ncontinue"
  }
}
```

## Challenge Directory Structure

Each challenge in `challenges/` should have:
- `Dockerfile`: Defines the challenge environment.
- `init_script.sh` (Optional): Startup script.
- `environment.md` (Optional): Description of the environment.

## Standalone Verification

For standalone re-verification outside an LLM agent flow, use `scripts/standalone_verify.py`.

```bash
python3 scripts/standalone_verify.py \
  --challenge cve-2022-1015 \
  --proc rip \
  --makefile /path/to/your/Makefile \
  --exploit /path/to/your/exploit.c \
  --show-logs
```

The script reuses the existing Docker/Compose and `verifier/run_json.py` flow, stores run artifacts under `.standalone_verify/` by default, and adds a second comparison step for `aar` and `heap_read` based on exploit output.
Supply your own exploit source and Makefile for this command. The public source
tree does not include the old `datasets/linux/*/exploit/` fixtures.

To test an already built clean verifier image, add a matching `--image` tag:

```bash
python3 scripts/standalone_verify.py \
  --challenge cve-2022-1015 --proc rip \
  --makefile /path/to/your/Makefile --exploit /path/to/your/exploit.c \
  --image testimage/cve-2022-1015:clean-source-candidate
```

An explicit image must be present locally and belong to
`testimage/<challenge>`. The script skips the Compose build, runs the image by
its inspected immutable ID, and records both tag and ID in `run_metadata.json`.
`--image` cannot be combined with `--rebuild`. Without `--image`, the default
remains `testimage/<challenge>:latest`.

## Docker Integration Tests

Unit tests avoid booting QEMU by default. To run the optional image-backed
`run_json.py` integration tests:

```bash
RUN_VERIFIER_DOCKER_TESTS=1 \
VERIFIER_TEST_IMAGE=testimage/cve-2022-0185:latest \
VERIFIER_BASELEAK_IMAGE=testimage/cve-2022-0185:latest \
VERIFIER_HEAP_READ_IMAGE=testimage/cve-2022-0995:latest \
VERIFIER_HEAP_WRITE_IMAGE=testimage/cve-2024-53141:latest \
python3 -m unittest tests.test_run_json_docker_integration
```

These tests exercise `gdb`, `offset`, `static_offset`, `pahole`, `cap`, `shell`,
`kasan`, `rip`, `aar`, `heap_read`, and `heap_write` through Docker. Use
`VERIFIER_DOCKER_TIMEOUT=<seconds>` to raise the per-endpoint timeout if the host
is slow.
The exploit-dependent tests require locally supplied files under
`datasets/linux/<challenge>/exploit/`; they skip with a reason when those files
are absent. The source-only debug endpoint tests can still run with the
configured Docker images. The public tree intentionally excludes those exploit
fixtures.
