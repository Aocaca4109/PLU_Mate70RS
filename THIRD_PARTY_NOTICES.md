# Third-Party Notices & Licensing

This repository contains components under different open-source licenses:

## Repository Component Licenses
- `ksu/kmod/`, `ksu/probe/`, `ksu/userspace/`: Licensed under **GPL-2.0** (`SPDX-License-Identifier: GPL-2.0`), see root `LICENSE`.
- `exploit/`: Distributed under **GPL-3.0** (`LICENSES/GPL-3.0.txt`) to remain license-compatible with Apache-2.0 / MIT third-party components linked into `exploit/g182a`, except where upstream files retain their original headers.
- `host/`, `scripts/`: Distributed under **GPL-3.0** (`LICENSES/GPL-3.0.txt`).

## KernelSU
- Upstream: https://github.com/tiann/KernelSU (GPL-3.0)
- Corresponding source for the bundled v3.3.2 binaries: https://github.com/tiann/KernelSU/tree/v3.3.2
- `ksu/kmod/` and `ksu/userspace/` implement a KernelSU-compatible kernel module and userspace tooling distributed under GPL-2.0 as declared in the source headers (`SPDX-License-Identifier: GPL-2.0`).
- `ksu/build/KernelSU.apk` and `ksu/build/ksud.real` are unmodified binaries from KernelSU v3.3.2 and remain under **GPL-3.0**. See `LICENSES/GPL-3.0.txt`.

## KernelSnitch
- Upstream: https://github.com/lukasmaar/kernelsnitch
- `exploit/ksn/kernelsnitch/` is derived from the KernelSnitch project (with `futex_hash.h` also incorporating Jenkins `jhash` code with original inline copyright notices preserved). See `LICENSES/Apache-2.0.txt` and inline file headers for details.

## FinaSU
- Upstream: https://github.com/LyraVoid/FinaSU
- `ksu/kmod/` and `scripts/patch_finasu.sh` reference FinaSU UAPI 7 ioctl and manager conventions for compatibility; no FinaSU APK or binaries are bundled in this repository.
