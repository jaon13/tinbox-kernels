#!/usr/bin/env python3
"""Self-contained Ed25519 (RFC 8032) release signing, verification, and manifest tool.

Zero third-party dependencies: uses Python standard library (`hashlib.sha512`) only.
Designed for the `tinbox` external GPL-2.0-only Linux kernel release pipeline.

CLI modes:
  --keygen          Generate a raw 32-byte Ed25519 seed (hex) and public key (hex).
  --derive-pub      Derive the 32-byte public key (hex) from a private seed (file or env).
  --build-manifest  Build canonical `kernels-manifest.json` (schema_version=1) from real ELFs.
  --sign            Sign exact UTF-8 bytes of a manifest file -> lowercase 128-hex signature.
  --verify          Verify a manifest file against a signature and public key.
  --tamper-selftest Prove RFC 8032 vector #1/#2 PASS, valid sig PASS, and tamper cases FAIL.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import struct
import sys
from typing import Any

# ---------------------------------------------------------------------------
# Pure-stdlib RFC 8032 Ed25519 implementation
# ---------------------------------------------------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493


def _inv(z: int) -> int:
    return pow(z, _P - 2, _P)


_D = (-121665 * _inv(121666)) % _P
_D2 = (2 * _D) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    y2 = (y * y) % _P
    x2 = ((y2 - 1) * _inv((_D * y2 + 1) % _P)) % _P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = (4 * _inv(5)) % _P
_BX = _recover_x(_BY, 0)
if _BX is None:
    raise RuntimeError("Failed to compute Ed25519 base point X coordinate")

# Extended twisted Edwards coordinates: (X, Y, Z, T) where x=X/Z, y=Y/Z, x*y=T/Z
Point = tuple[int, int, int, int]
_IDENTITY: Point = (0, 1, 1, 0)
_BASE: Point = (_BX, _BY, 1, (_BX * _BY) % _P)


def _point_add(p: Point, q: Point) -> Point:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * _D2 * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(s: int, p: Point) -> Point:
    result = _IDENTITY
    addend = p
    k = s
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _point_equal(p: Point, q: Point) -> bool:
    if (p[0] * q[2] - q[0] * p[2]) % _P != 0:
        return False
    if (p[1] * q[2] - q[1] * p[2]) % _P != 0:
        return False
    return True


def _point_encode(p: Point) -> bytes:
    x, y, z, _ = p
    zi = _inv(z)
    xp = (x * zi) % _P
    yp = (y * zi) % _P
    out = bytearray(yp.to_bytes(32, "little"))
    out[31] |= (xp & 1) << 7
    return bytes(out)


def _point_decode(raw: bytes) -> Point | None:
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _clamp_scalar(raw32: bytes) -> int:
    buf = bytearray(raw32)
    buf[0] &= 248
    buf[31] &= 127
    buf[31] |= 64
    return int.from_bytes(buf, "little")


def _expand_seed(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError(f"Ed25519 private seed must be 32 bytes, got {len(seed)}")
    h = _sha512(seed)
    return _clamp_scalar(h[:32]), h[32:]


def ed25519_public_key(seed: bytes) -> bytes:
    a, _ = _expand_seed(seed)
    return _point_encode(_point_mul(a, _BASE))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    a, prefix = _expand_seed(seed)
    pk = _point_encode(_point_mul(a, _BASE))
    r = int.from_bytes(_sha512(prefix + message), "little") % _L
    r_enc = _point_encode(_point_mul(r, _BASE))
    k = int.from_bytes(_sha512(r_enc + pk + message), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    a_pt = _point_decode(public_key)
    r_pt = _point_decode(r_bytes)
    if a_pt is None or r_pt is None:
        return False
    k = int.from_bytes(_sha512(r_bytes + public_key + message), "little") % _L
    lhs = _point_mul(s, _BASE)
    rhs = _point_add(r_pt, _point_mul(k, a_pt))
    return _point_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# Key / hex / ELF helpers
# ---------------------------------------------------------------------------

def _parse_hex_bytes(text: str, expected_len: int, label: str) -> bytes:
    lines = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    cleaned = "".join(lines).lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != expected_len * 2:
        raise ValueError(
            f"{label} must be {expected_len * 2} hex chars ({expected_len} bytes), got {len(cleaned)}"
        )
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError(f"{label} contains invalid hex: {exc}") from exc


def _load_hex_file(path: Path, expected_len: int, label: str) -> bytes:
    return _parse_hex_bytes(path.read_text(encoding="utf-8"), expected_len, label)


def _load_private_seed(priv_path: str | None, priv_env: str | None) -> bytes:
    if priv_env:
        raw = os.environ.get(priv_env)
        if not raw:
            raise ValueError(f"Environment variable '{priv_env}' is not set or empty")
        return _parse_hex_bytes(raw, 32, f"env:{priv_env}")
    if priv_path:
        return _load_hex_file(Path(priv_path), 32, f"private key '{priv_path}'")
    raise ValueError("Provide either --priv <path> or --priv-env <VAR>")


def _write_utf8_lf(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def _verify_elf64_x86_64(path: Path) -> None:
    data = path.read_bytes()[:64]
    if len(data) < 64:
        raise ValueError(f"'{path}' is too small ({len(data)} bytes) to be an ELF64 image")
    magic = data[:4]
    ei_class = data[4]
    ei_data = data[5]
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if magic != b"\x7fELF" or ei_class != 2 or ei_data != 1 or e_machine != 62:
        raise ValueError(
            f"'{path}' is not a valid ELF64 little-endian x86_64 binary "
            f"(magic={magic!r}, class={ei_class}, data={ei_data}, e_type={e_type}, e_machine={e_machine})"
        )


def _verify_kernel_image(path: Path) -> None:
    size = path.stat().st_size
    with path.open("rb") as fh:
        data = fh.read(64)
    if len(data) < 64:
        raise ValueError(f"'{path}' is too small ({len(data)} bytes) to be a kernel image")
    if data[:4] == b"\x7fELF":
        ei_class = data[4]
        ei_data = data[5]
        e_type, e_machine = struct.unpack_from("<HH", data, 16)
        if ei_class != 2 or ei_data != 1 or e_machine not in (62, 183):
            raise ValueError(
                f"'{path}' is not a supported ELF64 LE x86_64/aarch64 kernel "
                f"(class={ei_class}, data={ei_data}, e_type={e_type}, e_machine={e_machine})"
            )
        return
    if data[:2] == b"MZ" and size >= 65536:
        return
    raise ValueError(
        f"'{path}' is neither an ELF64 x86_64/aarch64 kernel nor a bzImage/EFI-stub Image (size={size}, magic={data[:4]!r})"
    )


def _parse_extra_kernel_spec(spec: str) -> tuple[str, Path, Path]:
    import re
    parts = re.split(r":(?![\\/])", spec, maxsplit=2)
    if len(parts) != 3 or not all(parts):
        raise ValueError(
            f"Invalid --extra-kernel '{spec}' (expected <profile>:<kernel_path>:<config_path>)"
        )
    return parts[0].strip(), Path(parts[1]), Path(parts[2])


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# RFC 8032 Section 7.1 test vectors
# ---------------------------------------------------------------------------

_RFC8032_V1_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
_RFC8032_V1_PUB = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)
_RFC8032_V1_MSG = b""
_RFC8032_V1_SIG = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)

_RFC8032_V2_SEED = bytes.fromhex(
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
)
_RFC8032_V2_PUB = bytes.fromhex(
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
)
_RFC8032_V2_MSG = b"\x72"
_RFC8032_V2_SIG = bytes.fromhex(
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
)


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------

def cmd_keygen(args: argparse.Namespace) -> int:
    priv_path = Path(args.priv_out)
    pub_path = Path(args.pub_out)
    if not args.force:
        for p in (priv_path, pub_path):
            if p.exists():
                raise FileExistsError(f"Refusing to overwrite existing file '{p}' (use --force)")

    seed = secrets.token_bytes(32)
    pub = ed25519_public_key(seed)
    priv_content = seed.hex() + "\n"
    if args.dev_key_warning:
        priv_content = "# DO NOT USE IN PROD - dev/test key only\n" + priv_content
    _write_utf8_lf(priv_path, priv_content)
    _write_utf8_lf(pub_path, pub.hex() + "\n")
    print(f"KEYGEN OK | priv={priv_path} | pub={pub_path} | pub_hex={pub.hex()}")
    return 0


def cmd_derive_pub(args: argparse.Namespace) -> int:
    seed = _load_private_seed(args.priv, args.priv_env)
    pub = ed25519_public_key(seed)
    if args.pub_out:
        _write_utf8_lf(Path(args.pub_out), pub.hex() + "\n")
    print(pub.hex())
    return 0


def _join_download_url(base_url: str, filename: str) -> str:
    return base_url.rstrip("/") + "/" + filename


def cmd_build_manifest(args: argparse.Namespace) -> int:
    has_legacy = any(
        getattr(args, k) is not None
        for k in ("whpx_elf", "whpx_config", "openvmm_elf", "openvmm_config")
    )
    extra_specs = [_parse_extra_kernel_spec(s) for s in (args.extra_kernel or [])]
    if not has_legacy and not extra_specs:
        raise ValueError(
            "Provide either --whpx-*/--openvmm-* kernel flags or at least one --extra-kernel entry"
        )

    whpx_elf = Path(args.whpx_elf) if args.whpx_elf else None
    whpx_cfg = Path(args.whpx_config) if args.whpx_config else None
    ovmm_elf = Path(args.openvmm_elf) if args.openvmm_elf else None
    ovmm_cfg = Path(args.openvmm_config) if args.openvmm_config else None

    if has_legacy:
        if not all((whpx_elf, whpx_cfg, ovmm_elf, ovmm_cfg)):
            raise ValueError(
                "Legacy WHPX/OpenVMM mode requires all four of --whpx-elf, --whpx-config, --openvmm-elf, --openvmm-config"
            )
        assert whpx_elf and whpx_cfg and ovmm_elf and ovmm_cfg
        for p in (whpx_elf, whpx_cfg, ovmm_elf, ovmm_cfg):
            if not p.is_file():
                raise FileNotFoundError(f"Required input file not found: '{p}'")
        _verify_elf64_x86_64(whpx_elf)
        _verify_elf64_x86_64(ovmm_elf)

    for profile, k_path, c_path in extra_specs:
        for p in (k_path, c_path):
            if not p.is_file():
                raise FileNotFoundError(f"Required input file for '{profile}' not found: '{p}'")
        _verify_kernel_image(k_path)

    source_url = args.source_url
    source_sha256 = args.source_sha256
    if args.kernel_info:
        info_path = Path(args.kernel_info)
        info: dict[str, Any] = json.loads(info_path.read_text(encoding="utf-8-sig"))
        source_url = source_url or info.get("source_url")
        source_sha256 = source_sha256 or info.get("source_tarball_sha256") or info.get("source_sha256")
        if whpx_cfg and "base_config_sha256" in info:
            actual_base = _sha256_file(whpx_cfg)
            if actual_base != str(info["base_config_sha256"]).lower():
                raise ValueError(
                    f"WHPX config SHA-256 mismatch vs kernel_info base_config_sha256: "
                    f"{actual_base} != {info['base_config_sha256']}"
                )
        if ovmm_cfg and "config_sha256" in info:
            actual_ovmm_cfg = _sha256_file(ovmm_cfg)
            if actual_ovmm_cfg != str(info["config_sha256"]).lower():
                raise ValueError(
                    f"OpenVMM config SHA-256 mismatch vs kernel_info config_sha256: "
                    f"{actual_ovmm_cfg} != {info['config_sha256']}"
                )
        if ovmm_elf and "vmlinux_sha256" in info:
            actual_ovmm_elf = _sha256_file(ovmm_elf)
            if actual_ovmm_elf != str(info["vmlinux_sha256"]).lower():
                raise ValueError(
                    f"OpenVMM ELF SHA-256 mismatch vs kernel_info vmlinux_sha256: "
                    f"{actual_ovmm_elf} != {info['vmlinux_sha256']}"
                )

    if not source_url or not source_sha256:
        raise ValueError("source_url and source_sha256 are required (via --kernel-info or explicit flags)")

    kernels_map: dict[str, dict[str, Any]] = {}
    if whpx_elf and whpx_cfg and ovmm_elf and ovmm_cfg:
        kernels_map["whpx"] = {
            "filename": whpx_elf.name,
            "download_url": _join_download_url(args.base_url, whpx_elf.name),
            "size_bytes": whpx_elf.stat().st_size,
            "sha256": _sha256_file(whpx_elf),
            "config_sha256": _sha256_file(whpx_cfg),
        }
        kernels_map["openvmm"] = {
            "filename": ovmm_elf.name,
            "download_url": _join_download_url(args.base_url, ovmm_elf.name),
            "size_bytes": ovmm_elf.stat().st_size,
            "sha256": _sha256_file(ovmm_elf),
            "config_sha256": _sha256_file(ovmm_cfg),
        }
    for profile, k_path, c_path in extra_specs:
        kernels_map[profile] = {
            "filename": k_path.name,
            "download_url": _join_download_url(args.base_url, k_path.name),
            "size_bytes": k_path.stat().st_size,
            "sha256": _sha256_file(k_path),
            "config_sha256": _sha256_file(c_path),
        }

    manifest: dict[str, Any] = {
        "schema_version": 1,
        "release_tag": args.release_tag,
        "created_at_utc": args.created_at or _utc_now_iso(),
        "license": "GPL-2.0-only",
        "source_url": source_url,
        "source_sha256": str(source_sha256).lower(),
        "kernels": kernels_map,
    }

    out_path = Path(args.out)
    rendered = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    _write_utf8_lf(out_path, rendered)
    print(f"MANIFEST OK | out={out_path} | sha256={_sha256_file(out_path)}")
    for profile, entry in kernels_map.items():
        print(f"  {profile}: {entry['filename']} ({entry['size_bytes']} B) sha256={entry['sha256']}")
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    seed = _load_private_seed(args.priv, args.priv_env)
    payload = Path(args.input).read_bytes()
    sig = ed25519_sign(seed, payload)
    pub = ed25519_public_key(seed)
    assert ed25519_verify(pub, payload, sig), "Internal error: freshly created signature failed verification"
    out_path = Path(args.out)
    _write_utf8_lf(out_path, sig.hex().lower() + "\n")
    print(f"SIGN OK | in={args.input} | out={out_path} | pub={pub.hex()} | sig_len={len(sig)}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    pub = _load_hex_file(Path(args.pub), 32, f"public key '{args.pub}'")
    sig = _load_hex_file(Path(args.sig), 64, f"signature '{args.sig}'")
    payload = Path(args.input).read_bytes()
    ok = ed25519_verify(pub, payload, sig)
    if ok:
        print(
            f"VERIFY PASS | in={args.input} | manifest_sha256={hashlib.sha256(payload).hexdigest()} | pub={pub.hex()}"
        )
        return 0
    print(f"VERIFY FAIL | in={args.input} | pub={pub.hex()}", file=sys.stderr)
    return 1


def cmd_tamper_selftest(args: argparse.Namespace) -> int:
    checks: list[tuple[str, bool]] = []

    # 1. RFC 8032 §7.1 Test Vector #1 (empty message)
    v1_pub = ed25519_public_key(_RFC8032_V1_SEED)
    v1_sig = ed25519_sign(_RFC8032_V1_SEED, _RFC8032_V1_MSG)
    v1_ok = (
        v1_pub == _RFC8032_V1_PUB
        and v1_sig == _RFC8032_V1_SIG
        and ed25519_verify(v1_pub, _RFC8032_V1_MSG, v1_sig)
    )
    checks.append(("RFC 8032 Test Vector #1 (keygen+sign+verify)", v1_ok))

    # 2. RFC 8032 §7.1 Test Vector #2 (1-byte message 0x72)
    v2_pub = ed25519_public_key(_RFC8032_V2_SEED)
    v2_sig = ed25519_sign(_RFC8032_V2_SEED, _RFC8032_V2_MSG)
    v2_ok = (
        v2_pub == _RFC8032_V2_PUB
        and v2_sig == _RFC8032_V2_SIG
        and ed25519_verify(v2_pub, _RFC8032_V2_MSG, v2_sig)
    )
    checks.append(("RFC 8032 Test Vector #2 (keygen+sign+verify)", v2_ok))

    # 3. Manifest checks: use caller files if provided, otherwise ephemeral manifest + key
    if args.input and args.sig and args.pub:
        msg = Path(args.input).read_bytes()
        sig = _load_hex_file(Path(args.sig), 64, "signature")
        pub = _load_hex_file(Path(args.pub), 32, "public key")
    else:
        seed = secrets.token_bytes(32)
        pub = ed25519_public_key(seed)
        msg = json.dumps({"schema_version": 1, "release_tag": "selftest"}, indent=2).encode("utf-8") + b"\n"
        sig = ed25519_sign(seed, msg)

    checks.append(("Valid signature PASS", ed25519_verify(pub, msg, sig)))

    # 4. Flipped signature byte must FAIL (test both R half and S half)
    bad_sig_r = bytearray(sig)
    bad_sig_r[0] ^= 0x01
    checks.append(("Flipped sig byte (R[0]) FAIL", not ed25519_verify(pub, msg, bytes(bad_sig_r))))

    bad_sig_s = bytearray(sig)
    bad_sig_s[63] ^= 0x01
    checks.append(("Flipped sig byte (S[31]) FAIL", not ed25519_verify(pub, msg, bytes(bad_sig_s))))

    # 5. Flipped manifest byte must FAIL
    bad_msg = bytearray(msg)
    bad_msg[len(bad_msg) // 2] ^= 0x01
    checks.append(("Flipped manifest byte FAIL", not ed25519_verify(pub, bytes(bad_msg), sig)))

    # 6. Wrong public key must FAIL
    wrong_pub = ed25519_public_key(secrets.token_bytes(32))
    checks.append(("Wrong public key FAIL", not ed25519_verify(wrong_pub, msg, sig)))

    # 7. Non-canonical S >= L must FAIL
    bad_s_sig = sig[:32] + (_L + 1).to_bytes(32, "little")
    checks.append(("Non-canonical S >= L FAIL", not ed25519_verify(pub, msg, bad_s_sig)))

    all_ok = True
    for name, passed in checks:
        status = "PASS" if passed else "FAIL"
        print(f"SELFTEST [{status}] {name}")
        if not passed:
            all_ok = False

    if all_ok:
        print(f"TAMPER SELFTEST PASS ({len(checks)}/{len(checks)})")
        return 0
    print("TAMPER SELFTEST FAIL", file=sys.stderr)
    return 1


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Self-contained RFC 8032 Ed25519 release signing & manifest tool"
    )
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--keygen", action="store_true", help="Generate Ed25519 keypair (hex)")
    mode.add_argument("--derive-pub", action="store_true", help="Derive public key hex from private seed")
    mode.add_argument("--build-manifest", action="store_true", help="Build kernels-manifest.json")
    mode.add_argument("--sign", action="store_true", help="Sign file bytes -> 128-hex signature")
    mode.add_argument("--verify", action="store_true", help="Verify file signature")
    mode.add_argument("--tamper-selftest", action="store_true", help="Run RFC 8032 + tamper self-test")

    # Keygen / derive / key options
    p.add_argument("--priv-out", help="Output path for private seed hex (32B)")
    p.add_argument("--pub-out", help="Output path for public key hex (32B)")
    p.add_argument("--priv", help="Input path for private seed hex (32B)")
    p.add_argument("--priv-env", help="Environment variable holding private seed hex (32B)")
    p.add_argument("--pub", help="Input path for public key hex (32B)")
    p.add_argument("--force", action="store_true", help="Allow overwriting existing key files")
    p.add_argument("--dev-key-warning", action="store_true", help="Add DO NOT USE IN PROD comment to priv file")

    # Manifest options
    p.add_argument("--release-tag", help="Release tag, e.g. kernels-v6.12.123-r1")
    p.add_argument("--base-url", help="Base download URL prefix for kernel ELFs")
    p.add_argument("--whpx-elf", help="Path to vmlinux-engine.elf")
    p.add_argument("--whpx-config", help="Path to engine.config")
    p.add_argument("--openvmm-elf", help="Path to vmlinux-openvmm.elf")
    p.add_argument("--openvmm-config", help="Path to openvmm.config")
    p.add_argument(
        "--extra-kernel",
        action="append",
        help="Additional kernel profile entry: <profile>:<kernel_path>:<config_path>",
    )
    p.add_argument("--kernel-info", help="Path to artifacts/kernel_v1_info.json")
    p.add_argument("--source-url", help="Override Linux source tarball URL")
    p.add_argument("--source-sha256", help="Override Linux source tarball SHA-256")
    p.add_argument("--created-at", help="Override created_at_utc ISO-8601 timestamp")

    # Sign / verify I/O
    p.add_argument("--in", dest="input", help="Input manifest file path")
    p.add_argument("--out", help="Output manifest or signature file path")
    p.add_argument("--sig", help="Input signature file path (128 hex chars)")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.keygen:
            if not args.priv_out or not args.pub_out:
                parser.error("--keygen requires --priv-out and --pub-out")
            return cmd_keygen(args)
        if args.derive_pub:
            return cmd_derive_pub(args)
        if args.build_manifest:
            required = ["release_tag", "base_url", "out"]
            missing = [f"--{k.replace('_', '-')}" for k in required if not getattr(args, k)]
            if missing:
                parser.error(f"--build-manifest missing required flags: {', '.join(missing)}")
            return cmd_build_manifest(args)
        if args.sign:
            if not args.input or not args.out:
                parser.error("--sign requires --in and --out")
            return cmd_sign(args)
        if args.verify:
            if not args.input or not args.sig or not args.pub:
                parser.error("--verify requires --in, --sig, and --pub")
            return cmd_verify(args)
        if args.tamper_selftest:
            return cmd_tamper_selftest(args)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
