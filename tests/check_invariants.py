#!/usr/bin/env python3
"""Static source, script, license, and signal invariants for xkcptun."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

DAEMON_MODULES = [
    "xkcp_mon.c",
    "xkcp_server.c",
    "xkcp_client.c",
    "udp_server.c",
    "udp_proxy.c",
    "tcp_proxy.c",
    "tcp_client.c",
    "jwHash.c",
    "ikcp.c",
    "xkcp_util.c",
    "xkcp_auth.c",
    "xkcp_config.c",
    "xkcp_sockbuf.c",
    "fec.c",
]


def strip_c_comments_and_strings(src: str) -> str:
    pattern = re.compile(
        r'//.*?$|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
        re.DOTALL | re.MULTILINE,
    )

    def repl(match: re.Match[str]) -> str:
        text = match.group(0)
        if text.startswith(('"', "'")):
            return '""'
        return "\n" * text.count("\n")

    return pattern.sub(repl, src)


def check_c_source_invariants() -> list[str]:
    errors: list[str] = []
    for c_path in sorted(REPO_ROOT.glob("*.[ch]")):
        name = c_path.name
        raw = c_path.read_text(encoding="utf-8")
        cleaned = strip_c_comments_and_strings(raw)

        # 1. No /proc/sys/ mutations or sysctl -w in non-test C sources
        if not name.startswith("test_"):
            if "/proc/sys/" in raw or "sysctl -w" in raw:
                errors.append(f"{name}: forbidden /proc/sys/ or sysctl mutation")

        # 2. No raw setsockopt SO_RCVBUF/SO_SNDBUF outside xkcp_sockbuf.c
        if name != "xkcp_sockbuf.c":
            for lineno, line in enumerate(cleaned.splitlines(), start=1):
                if "setsockopt" in line and re.search(
                    r"\b(SO_RCVBUF|SO_SNDBUF|SO_RCVBUFFORCE|SO_SNDBUFFORCE)\b", line
                ):
                    errors.append(
                        f"{name}:{lineno}: raw SO_RCVBUF/SO_SNDBUF setsockopt outside xkcp_sockbuf.c"
                    )

        # 3. No blocking gethostbyname / gethostbyaddr anywhere
        for lineno, line in enumerate(cleaned.splitlines(), start=1):
            if re.search(r"\bgethostby(name|addr)\s*\(", line):
                errors.append(f"{name}:{lineno}: forbidden blocking gethostby* call")

    # 4. No abort() or assert() in daemon/network/hash modules
    for mod in DAEMON_MODULES:
        mod_path = REPO_ROOT / mod
        if not mod_path.exists():
            continue
        cleaned = strip_c_comments_and_strings(mod_path.read_text(encoding="utf-8"))
        for lineno, line in enumerate(cleaned.splitlines(), start=1):
            if re.search(r"\b(abort|assert)\s*\(", line):
                errors.append(f"{mod}:{lineno}: forbidden abort()/assert() in daemon module")

    return errors


def check_packaging_and_service() -> list[str]:
    errors: list[str] = []
    lic_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    if "GNU GENERAL PUBLIC LICENSE" in lic_text and "Version 3" in lic_text:
        arch_sh = (REPO_ROOT / "package_arch.sh").read_text(encoding="utf-8")
        if re.search(r"^\s*license\s*=\s*MIT\b", arch_sh, re.MULTILINE):
            errors.append("package_arch.sh: license = MIT contradicts GPLv3 LICENSE")
        if not re.search(r"^\s*license\s*=\s*GPL3\b", arch_sh, re.MULTILINE):
            errors.append("package_arch.sh: expected license = GPL3")

    svc_path = REPO_ROOT / "xkcptun.service"
    if svc_path.exists():
        svc_text = svc_path.read_text(encoding="utf-8")
        util_text = (REPO_ROOT / "xkcp_util.c").read_text(encoding="utf-8")
        for m in re.finditer(r"ExecReload=.*?-([A-Z0-9]+)\b", svc_text):
            sig_short = m.group(1)
            sig_name = sig_short if sig_short.startswith("SIG") else f"SIG{sig_short}"
            if sig_name not in util_text:
                errors.append(
                    f"xkcptun.service: ExecReload sends {sig_name}, which is not handled in xkcp_util.c"
                )
    return errors


def check_shellcheck() -> list[str]:
    errors: list[str] = []
    scripts: list[Path] = sorted(REPO_ROOT.glob("*.sh"))
    scripts.extend(sorted((REPO_ROOT / "benchmark_configs").glob("*.sh")))
    scripts.extend(sorted((REPO_ROOT / ".github" / "workflows").glob("*.sh")))
    hook = REPO_ROOT / ".githooks" / "commit-msg"
    if hook.is_file():
        scripts.append(hook)

    shellcheck = shutil.which("shellcheck")
    if not shellcheck:
        fallback = Path.home() / ".local" / "bin" / "shellcheck"
        if fallback.is_file() and os.access(fallback, os.X_OK):
            shellcheck = str(fallback)
    if shellcheck and scripts:
        proc = subprocess.run(
            [shellcheck, *[str(s) for s in scripts]],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"shellcheck failed:\n{proc.stdout}{proc.stderr}".strip())
    return errors


def check_utf8_and_lf() -> list[str]:
    errors: list[str] = []
    text_exts = {
        ".c",
        ".h",
        ".py",
        ".sh",
        ".toml",
        ".yml",
        ".yaml",
        ".md",
        ".service",
    }
    text_names = {
        "CMakeLists.txt",
        "Makefile",
        "LICENSE",
        ".editorconfig",
        ".gitattributes",
        "commit-msg",
    }
    for root, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = [
            d
            for d in dirs
            if d not in {".git", "dist", "CMakeFiles"} and not d.startswith("build")
        ]
        for fname in sorted(files):
            fpath = Path(root) / fname
            if fpath.suffix not in text_exts and fname not in text_names:
                continue
            raw = fpath.read_bytes()
            try:
                raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                errors.append(f"{fpath.relative_to(REPO_ROOT)}: invalid UTF-8 ({exc})")
                continue
            if b"\r\n" in raw:
                errors.append(f"{fpath.relative_to(REPO_ROOT)}: CRLF line endings found")
    return errors


def main() -> int:
    errors: list[str] = []
    errors.extend(check_c_source_invariants())
    errors.extend(check_packaging_and_service())
    errors.extend(check_shellcheck())
    errors.extend(check_utf8_and_lf())

    if errors:
        for err in errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1

    print("[PASS] xkcptun invariants verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
