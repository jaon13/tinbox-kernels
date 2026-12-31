# tinbox-kernels

External reproducible **`GPL-2.0-only`** Linux `6.12.123 LTS` guest kernels (Ed25519-signed) for [jaon13/tinbox](https://github.com/jaon13/tinbox).

## Policy

- **Zero binaries in Git**: No `vmlinux*.elf` binaries are committed to this repository.
- **Reproducible CI builds**: GitHub Actions downloads Linux `6.12.123` from `cdn.kernel.org`, verifies the tarball SHA-256, builds `vmlinux-engine.elf` (WHPX) and `vmlinux-openvmm.elf` (OpenVMM SMP), generates `SHA256SUMS` + `kernels-manifest.json`, and signs the manifest with Ed25519.
- **Client verification**: `tinbox` verifies both the Ed25519 signature (`kernels-manifest.json.sig`) and the downloaded kernel SHA-256 automatically:

```powershell
tinbox kernel fetch `
  --manifest https://github.com/jaon13/tinbox-kernels/releases/download/kernels-v6.12.123-r1/kernels-manifest.json `
  --profile whpx

tinbox kernel fetch `
  --manifest https://github.com/jaon13/tinbox-kernels/releases/download/kernels-v6.12.123-r1/kernels-manifest.json `
  --profile openvmm
```

## Layout

- `configs/engine.config` — Linux `6.12.123` WHPX minimal `virtio-mmio` + `CONFIG_POSIX_TIMERS=y` config
- `configs/openvmm.config` — Linux `6.12.123` OpenVMM SMP + ACPI + PCI + Hyper-V + `CONFIG_POSIX_TIMERS=y` config
- `configs/gpu-overlay.fragment` — Built-in GPU-PV (`CONFIG_DXGKRNL=y`), zero-copy `CONFIG_EROFS_FS=y`, 9p/vsock, and bridge/NAT fragment applied on top of `Microsoft/config-wsl` & `config-wsl-arm64`
- `scripts/sign_release.py` — Pure-stdlib RFC 8032 Ed25519 manifest & signing tool (supports `--extra-kernel <profile>:<path>:<config>`)
- `.github/workflows/release-kernels.yml` — Automated WHPX/OpenVMM build, sign, self-test, and GitHub Release workflow
- `.github/workflows/release-gpu-kernels.yml` — Automated x86_64 (`kernel-gpu-x64.bin`) and ARM64 (`kernel-gpu-arm64.bin`) GPU-PV kernel release workflow

## GPU-PV Kernels (x86_64 & ARM64)

Trigger with a `gpu-kernels-v*` tag or manual `workflow_dispatch` to publish Ed25519-signed `microsoft/WSL2-Linux-Kernel` builds with built-in `dxgkrnl` + `CONFIG_EROFS_FS=y` + `CONFIG_BRIDGE=y` for Windows 10/11 x64 PCs and experimental Windows 11 ARM64 preview targets (CI-built, awaiting physical ARM64 GPU hardware validation).

## License

Published kernel binaries are **`GPL-2.0-only`**. Upstream source: <https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.123.tar.xz>. See [LICENSE](LICENSE).
