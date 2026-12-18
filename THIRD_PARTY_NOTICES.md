# Linux verifier third-party notices

KEX-authored code in this repository is licensed under the
[MIT License](LICENSE), except for source files with an explicit different
license. This inventory covers components installed or invoked by
`Dockerfile.verifier`; those components retain their own licenses.

The kernel module source files `verifier_engine/aaw_verifier.c` and
`verifier_engine/heap_verifier.c` carry `SPDX-License-Identifier:
GPL-2.0-only` and are excluded from the repository's MIT license. The complete
GPL version 2 text is in
[`LICENSES/GPL-2.0-only.txt`](LICENSES/GPL-2.0-only.txt). Keep the source,
modifications, build scripts, and license information together when distributing
the compiled modules or an image containing them.

The user-space helpers `verifier_engine/check_manupulate.c` and
`verifier_includes/kex_allocator.h` are marked MIT in their own source headers
so that the license remains identifiable when they are copied elsewhere.

| Component | How it is used | Upstream license |
| --- | --- | --- |
| `python-magic` | Installed by pip in the verifier image. | MIT |
| `pydantic` | Installed by pip in the verifier image. | MIT |
| `pexpect` | Installed by pip in the verifier image. | ISC |
| `psutil` | Installed by pip in the verifier image. | BSD-3-Clause |
| QEMU, virtme-ng, GDB, and pahole | Invoked by verifier code if available in its environment. | Mixed; check the versions actually present in the distributed image. |
| Other inherited image components | Present in the final image. | Mixed; inspect package license and copyright files. |

Some challenge base images build `libmnl.a` statically from Ubuntu's
LGPL-2.1 `libmnl-dev` source package. For CVE-2022-1015, the extracted source
and its copyright file are retained at `/usr/src/libmnl-source` in the final
image. Check source availability separately for each other challenge image.

The Dockerfile leaves pip versions unpinned. Before distributing an image,
record its digest, base image digest, installed package versions, license and
notice files, and a software bill of materials. Preserve package notices and
meet any corresponding source or source-offer obligations for distributed
copyleft binaries. This source inventory is not a complete inventory for a
built image.

Upstream references: [Linux kernel licensing rules](https://www.kernel.org/doc/html/latest/process/license-rules.html),
[GNU GPL version 2](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html),
[QEMU](https://www.qemu.org/docs/master/about/license.html),
[virtme-ng](https://github.com/arighi/virtme-ng),
[GDB](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Copying.html), and
[dwarves/pahole](https://github.com/acmel/dwarves).
