#!/usr/bin/env python3
"""
Integration test for xkcptun egress_proxy and automatic fallback to direct connection.
Tests:
1. Normal egress proxy routing through SOCKS5 proxy.
2. Automatic fallback to direct target connection when SOCKS5 proxy is unreachable.
3. Automatic resumption of egress proxy when SOCKS5 proxy recovers.
"""

import argparse
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

SCRIPT_DIR = Path(__file__).resolve().parent


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def resolve_binaries(cli_build_dir: str | None) -> tuple[Path, Path]:
    candidates: list[Path] = []
    if cli_build_dir:
        candidates.append(Path(cli_build_dir))
    env_dir = os.environ.get("XKCP_BUILD_DIR")
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.extend([Path.cwd(), SCRIPT_DIR / "build", SCRIPT_DIR])

    for d in candidates:
        srv = d / "xkcp_server"
        cli = d / "xkcp_client"
        if srv.is_file() and os.access(srv, os.X_OK) and cli.is_file() and os.access(cli, os.X_OK):
            return srv.resolve(), cli.resolve()

    raise FileNotFoundError(
        "Could not locate xkcp_server and xkcp_client binaries; pass --build-dir or set XKCP_BUILD_DIR"
    )


def recv_some(conn: socket.socket, n: int = 1024) -> bytes:
    conn.settimeout(2.0)
    return conn.recv(n)


def wait_tcp_port(port: int, timeout: float = 5.0) -> None:
    proc_tcp = Path("/proc/net/tcp")
    if not proc_tcp.exists():
        time.sleep(0.5)
        return
    needle = f"0100007F:{port:04X} 00000000:0000 0A"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if needle in proc_tcp.read_text(encoding="utf-8", errors="ignore"):
            return
        time.sleep(0.05)
    raise TimeoutError(f"Timed out waiting for listener 127.0.0.1:{port}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-dir", default=None, help="Directory containing xkcp_server and xkcp_client")
    args = parser.parse_args()

    server_bin, client_bin = resolve_binaries(args.build_dir)

    target_port = find_free_port()
    socks5_port = find_free_port()
    xkcp_server_port = find_free_port()
    xkcp_client_port = find_free_port()

    stop_target = threading.Event()
    stop_socks5 = threading.Event()
    socks5_ready = threading.Event()
    target_ready = threading.Event()
    state = {"socks5_hits": 0, "direct_hits": 0}

    def target_server() -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", target_port))
        s.listen(8)
        s.settimeout(0.2)
        target_ready.set()
        try:
            while not stop_target.is_set():
                try:
                    conn, _ = s.accept()
                except socket.timeout:
                    continue
                with conn:
                    state["direct_hits"] += 1
                    data = recv_some(conn)
                    conn.sendall(b"DIRECT_RESPONSE: " + data)
        finally:
            s.close()

    def socks5_server() -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", socks5_port))
        s.listen(8)
        s.settimeout(0.2)
        socks5_ready.set()
        try:
            while not stop_socks5.is_set():
                try:
                    conn, _ = s.accept()
                except socket.timeout:
                    continue
                with conn:
                    try:
                        state["socks5_hits"] += 1
                        _ = recv_some(conn, 256)
                        conn.sendall(b"\x05\x00")
                        _ = recv_some(conn, 256)
                        conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
                        cdata = recv_some(conn, 1024)
                        if cdata:
                            conn.sendall(b"PROXY_RESPONSE: " + cdata)
                    except OSError:
                        continue
        finally:
            s.close()

    t_target = threading.Thread(target=target_server, daemon=True)
    t_target.start()
    target_ready.wait(timeout=2.0)

    t_socks5 = threading.Thread(target=socks5_server, daemon=True)
    t_socks5.start()
    socks5_ready.wait(timeout=2.0)

    with tempfile.TemporaryDirectory(prefix="xkcp_egress_") as tmpdir:
        tmp = Path(tmpdir)
        server_toml = tmp / "server.toml"
        client_toml = tmp / "client.toml"

        server_toml.write_text(
            f"""[global]
local_interface = "127.0.0.1"
local_port = {xkcp_server_port}
key = "test-secret"
mode = "fast3"
egress_proxy = "127.0.0.1:{socks5_port}"
egress_fallback_direct = true
""",
            encoding="utf-8",
        )
        client_toml.write_text(
            f"""[global]
remote_addr = "127.0.0.1"
remote_port = {xkcp_server_port}
key = "test-secret"
mode = "fast3"

[[tunnel]]
name = "test_redir"
local_interface = "127.0.0.1"
local_port = {xkcp_client_port}
target_addr = "127.0.0.1"
target_port = {target_port}
dynamic_target = 1
""",
            encoding="utf-8",
        )

        env = os.environ.copy()
        # Disable LSan on daemon subprocesses only if interrupted, though SIGTERM exits cleanly via event_base_loopbreak
        p_server = subprocess.Popen([str(server_bin), "-c", str(server_toml), "-f", "-d", "1"], env=env)
        time.sleep(0.15)
        p_client = subprocess.Popen([str(client_bin), "-c", str(client_toml), "-f", "-d", "1"], env=env)

        try:
            wait_tcp_port(xkcp_client_port, timeout=5.0)
            time.sleep(0.1)

            # TEST 1: Egress proxy online
            state["socks5_hits"] = 0
            state["direct_hits"] = 0
            with socket.create_connection(("127.0.0.1", xkcp_client_port), timeout=3.0) as s:
                s.sendall(b"PING1")
                s.settimeout(3.0)
                resp1 = s.recv(1024)
            assert b"PROXY_RESPONSE: PING1" in resp1, f"Expected PROXY_RESPONSE, got {resp1!r}"
            assert state["socks5_hits"] == 1

            # TEST 2: Egress proxy offline -> automatic fallback to direct
            stop_socks5.set()
            t_socks5.join(timeout=2.0)

            with socket.create_connection(("127.0.0.1", xkcp_client_port), timeout=3.0) as s:
                s.sendall(b"PING2")
                s.settimeout(3.0)
                resp2 = s.recv(1024)
            assert b"DIRECT_RESPONSE: PING2" in resp2, f"Expected DIRECT_RESPONSE, got {resp2!r}"
            assert state["direct_hits"] == 1

            # TEST 3: Egress proxy restored -> automatic resumption
            stop_socks5.clear()
            socks5_ready.clear()
            state["socks5_hits"] = 0
            t_socks5 = threading.Thread(target=socks5_server, daemon=True)
            t_socks5.start()
            socks5_ready.wait(timeout=2.0)

            with socket.create_connection(("127.0.0.1", xkcp_client_port), timeout=3.0) as s:
                s.sendall(b"PING3")
                s.settimeout(3.0)
                resp3 = s.recv(1024)
            assert b"PROXY_RESPONSE: PING3" in resp3, f"Expected PROXY_RESPONSE, got {resp3!r}"
            assert state["socks5_hits"] == 1
        finally:
            p_client.terminate()
            p_server.terminate()
            rc_cli = p_client.wait(timeout=5.0)
            rc_srv = p_server.wait(timeout=5.0)
            stop_target.set()
            stop_socks5.set()
            t_target.join(timeout=2.0)
            if t_socks5.is_alive():
                t_socks5.join(timeout=2.0)
            assert rc_cli == 0, f"xkcp_client exited with {rc_cli}"
            assert rc_srv == 0, f"xkcp_server exited with {rc_srv}"

    print("[PASS] test_egress_fallback")
    return 0


if __name__ == "__main__":
    sys.exit(main())
