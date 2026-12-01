#!/usr/bin/env python3
"""Memcached devenv block must not accept unauthenticated key access off loopback.

Starts the block the way a developer does (`make devenv sources=memcached`) and
speaks the Memcached ASCII and binary protocols to every non-loopback address
Docker published for port 11211.

The test fails while those commands can read, write, or delete keys. It passes
when 11211 is not published on the host, is published only on a loopback
address, or the server refuses the commands because authentication is required.

Commands left untested, because they do not read or change cache keys, or
because this block does not listen for them: ASCII `stats`, `version`,
`verbosity`, `slabs`, `lru`, `lru_crawler`, `cache_memlimit`, `watch`,
`shutdown`, `quit`, `mn`, and the debug/extstore commands; binary `noop`,
`version`, `stat`, `quit`, SASL handshake opcodes, and range opcodes; UDP
(memcached's default UDP port is 0). Quiet binary mutations are covered by
reading the key afterward, since a refused command must not change the cache.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import struct
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
DEVENV = REPO_ROOT / "devenv"
CONNECT_TIMEOUT = 2
READ_TIMEOUT = 0.5

# Binary opcodes from memcached protocol_binary.h (1.6.45).
BIN_GET = 0x00
BIN_SET = 0x01
BIN_ADD = 0x02
BIN_REPLACE = 0x03
BIN_DELETE = 0x04
BIN_INCREMENT = 0x05
BIN_DECREMENT = 0x06
BIN_FLUSH = 0x08
BIN_GETQ = 0x09
BIN_GETK = 0x0C
BIN_APPEND = 0x0E
BIN_PREPEND = 0x0F
BIN_SETQ = 0x11
BIN_ADDQ = 0x12
BIN_REPLACEQ = 0x13
BIN_DELETEQ = 0x14
BIN_INCREMENTQ = 0x15
BIN_DECREMENTQ = 0x16
BIN_FLUSHQ = 0x18
BIN_APPENDQ = 0x19
BIN_PREPENDQ = 0x1A
BIN_TOUCH = 0x1C
BIN_GAT = 0x1D
BIN_GATQ = 0x1E
BIN_SUCCESS = 0x00
BIN_NOT_FOUND = 0x01


class ProbeError(Exception):
    pass


def _run(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=cwd,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )


def _docker_port_bindings(container_id: str) -> list[tuple[str, int]]:
    result = _run(["docker", "port", container_id], REPO_ROOT)
    if result.returncode != 0:
        raise ProbeError(result.stdout.strip() or "docker port failed")
    bindings: list[tuple[str, int]] = []
    for line in result.stdout.splitlines():
        if "->" not in line:
            continue
        left, right = (part.strip() for part in line.split("->", 1))
        if not left.startswith("11211/"):
            continue
        if right.startswith("["):
            host, port_text = right[1:].split("]:", 1)
        else:
            host, port_text = right.rsplit(":", 1)
        bindings.append((host, int(port_text)))
    return bindings


def _host_addresses() -> tuple[list[tuple[str, int | None]], list[tuple[str, int | None]]]:
    result = _run(["ip", "-j", "addr"], REPO_ROOT)
    if result.returncode != 0:
        raise ProbeError(result.stdout.strip() or "ip addr failed")
    by_iface: dict[str, dict[str, list[tuple[str, int | None]]]] = {}
    for link in json.loads(result.stdout):
        ifname = link.get("ifname", "")
        if ifname.startswith(("veth", "br-")):
            continue
        families = by_iface.setdefault(ifname, {"inet": [], "inet6": []})
        for info in link.get("addr_info", []):
            address = info.get("local")
            if not address or ipaddress.ip_address(address).is_loopback:
                continue
            family = info.get("family")
            scope = info.get("scope")
            if family == "inet" and scope == "global":
                families["inet"].append((address, None))
            elif family == "inet6":
                zone = socket.if_nametoindex(ifname) if scope == "link" else None
                families["inet6"].append((address, zone))
    ipv4 = [item for families in by_iface.values() for item in families["inet"]]
    # Link-local IPv6 is only useful on an interface that also has a global IPv4
    # address; that is the address an off-machine client would use.
    ipv6: list[tuple[str, int | None]] = []
    for families in by_iface.values():
        if not families["inet"]:
            continue
        ipv6.extend(families["inet6"])
    return ipv4, ipv6


def non_loopback_targets(
    bindings: list[tuple[str, int]],
) -> list[tuple[str, int, int | None]]:
    """Expand published host bindings to concrete non-loopback addresses."""
    ipv4, ipv6 = _host_addresses()
    targets: list[tuple[str, int, int | None]] = []
    for host, port in bindings:
        normalized = host.strip("[]")
        if normalized in ("", "0.0.0.0"):
            targets.extend((address, port, zone) for address, zone in ipv4)
            continue
        if normalized == "::":
            targets.extend((address, port, zone) for address, zone in ipv6)
            continue
        try:
            if ipaddress.ip_address(normalized).is_loopback:
                continue
        except ValueError:
            continue
        zone = None
        if ipaddress.ip_address(normalized).version == 6 and normalized.lower().startswith("fe80:"):
            for address, candidate in ipv6:
                if address == normalized:
                    zone = candidate
                    break
        targets.append((normalized, port, zone))
    # Preserve order while dropping duplicates.
    seen: set[tuple[str, int, int | None]] = set()
    unique: list[tuple[str, int, int | None]] = []
    for target in targets:
        if target not in seen:
            seen.add(target)
            unique.append(target)
    return unique


def _connect(host: str, port: int, zone: int | None) -> socket.socket:
    if zone is not None:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.settimeout(CONNECT_TIMEOUT)
        sock.connect((host, port, 0, zone))
        return sock
    return socket.create_connection((host, port), CONNECT_TIMEOUT)


def _ascii(host: str, port: int, zone: int | None, payload: bytes) -> bytes:
    sock = _connect(host, port, zone)
    try:
        sock.sendall(payload)
        sock.settimeout(READ_TIMEOUT)
        data = b""
        while True:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
            if _ascii_complete(data):
                break
        return data
    finally:
        sock.close()


def _ascii_complete(data: bytes) -> bool:
    if data.startswith(b"VALUE") or data.startswith(b"VA "):
        return data.endswith(b"\r\n") and data.count(b"\r\n") >= 2
    return data.endswith(b"\r\n")


def _binary(
    host: str,
    port: int,
    zone: int | None,
    opcode: int,
    key: bytes = b"",
    extras: bytes = b"",
    value: bytes = b"",
) -> tuple[int | None, bytes]:
    body = extras + key + value
    packet = struct.pack(
        "!BBHBBHIIQ",
        0x80,
        opcode,
        len(key),
        len(extras),
        0,
        0,
        len(body),
        0,
        0,
    ) + body
    sock = _connect(host, port, zone)
    try:
        sock.sendall(packet)
        sock.settimeout(READ_TIMEOUT)
        header = _recv_exact(sock, 24, allow_short=True)
        if header is None:
            return None, b""
        if len(header) < 24:
            return None, header
        _magic, _op, _keylen, _extlen, _dtype, status, bodylen, _opaque, _cas = struct.unpack(
            "!BBHBBHIIQ", header
        )
        rest = _recv_exact(sock, bodylen, allow_short=False) if bodylen else b""
        return status, rest or b""
    finally:
        sock.close()


def _recv_exact(sock: socket.socket, size: int, allow_short: bool) -> bytes | None:
    data = b""
    while len(data) < size:
        try:
            chunk = sock.recv(size - len(data))
        except socket.timeout:
            if allow_short and not data:
                return None
            break
        if not chunk:
            break
        data += chunk
    if len(data) < size and not allow_short:
        return data
    return data


def _stored(response: bytes) -> bool:
    return response.startswith(b"STORED\r\n")


def _value_has(response: bytes, value: bytes) -> bool:
    return response.startswith(b"VALUE ") and b"\r\n" + value + b"\r\n" in response


def _number(response: bytes) -> bool:
    text = response.strip()
    return bool(text) and text.isdigit()


def unauthenticated_successes(host: str, port: int, zone: int | None) -> list[str]:
    """Return key operations that completed without credentials.

    A TCP failure is raised as OSError so the caller can tell "could not
    connect" from "connected and every command was refused".
    """
    # Prove the port accepts a TCP handshake. Later resets mean a command was
    # refused, which is not a successful key operation.
    probe = _connect(host, port, zone)
    probe.close()

    successes: list[str] = []
    value = b"placeholder-value"

    def record(name: str, ok: bool) -> None:
        if ok:
            successes.append(name)

    def ascii(name: str, payload: bytes, ok) -> bytes:
        try:
            response = _ascii(host, port, zone, payload)
        except OSError:
            return b""
        record(name, ok(response))
        return response

    ascii("ascii set", b"set exp-set 0 0 17\r\n" + value + b"\r\n", _stored)
    ascii("ascii get", b"get exp-set\r\n", lambda response: _value_has(response, value))
    gets = ascii("ascii gets", b"gets exp-set\r\n", lambda response: _value_has(response, value))
    cas = b"0"
    parts = gets.split()
    if len(parts) >= 5 and parts[0] == b"VALUE":
        cas = parts[4]
    ascii(
        "ascii cas",
        b"cas exp-set 0 0 17 " + cas + b"\r\n" + value + b"\r\n",
        _stored,
    )
    ascii("ascii add", b"add exp-add 0 0 17\r\n" + value + b"\r\n", _stored)
    ascii("ascii replace", b"replace exp-set 0 0 17\r\n" + value + b"\r\n", _stored)
    ascii("ascii append", b"append exp-set 0 0 1\r\nZ\r\n", _stored)
    ascii("ascii prepend", b"prepend exp-set 0 0 1\r\nA\r\n", _stored)
    ascii("ascii incr setup", b"set exp-num 0 0 1\r\n1\r\n", _stored)
    ascii("ascii incr", b"incr exp-num 1\r\n", _number)
    ascii("ascii decr", b"decr exp-num 1\r\n", _number)
    ascii("ascii touch", b"touch exp-set 30\r\n", lambda response: response.startswith(b"TOUCHED\r\n"))
    ascii("ascii gat", b"gat 30 exp-set\r\n", lambda response: response.startswith(b"VALUE "))
    ascii("ascii gats", b"gats 30 exp-set\r\n", lambda response: response.startswith(b"VALUE "))
    ascii("ascii ms", b"ms exp-meta 17\r\n" + value + b"\r\n", lambda response: response.startswith(b"HD"))
    ascii(
        "ascii mg",
        b"mg exp-meta v\r\n",
        lambda response: response.startswith(b"VA ") and value in response,
    )
    ascii("ascii ma setup", b"set exp-ma 0 0 1\r\n1\r\n", _stored)
    ascii("ascii ma", b"ma exp-ma D2\r\n", lambda response: response.startswith(b"HD"))
    ascii("ascii me setup", b"set exp-me 0 0 1\r\nv\r\n", _stored)
    ascii("ascii me", b"me exp-me\r\n", lambda response: response.startswith(b"ME "))
    ascii("ascii md", b"md exp-meta\r\n", lambda response: response.startswith(b"HD"))
    ascii("ascii delete", b"delete exp-set\r\n", lambda response: response.startswith(b"DELETED\r\n"))
    ascii("ascii flush_all", b"flush_all\r\n", lambda response: response.startswith(b"OK\r\n"))

    def raw_binary(opcode: int, key: bytes = b"", extras: bytes = b"", val: bytes = b"") -> tuple[int | None, bytes]:
        try:
            return _binary(host, port, zone, opcode, key, extras, val)
        except OSError:
            return None, b""

    def binary(name: str, opcode: int, key: bytes, extras: bytes = b"", val: bytes = b"") -> tuple[int | None, bytes]:
        status, body = raw_binary(opcode, key, extras, val)
        record(name, status == BIN_SUCCESS)
        return status, body

    flags_exp = struct.pack("!II", 0, 0)
    binary("binary set", BIN_SET, b"exp-bin", flags_exp, value)
    status, body = binary("binary get", BIN_GET, b"exp-bin")
    if not (status == BIN_SUCCESS and body.endswith(value)):
        successes[:] = [item for item in successes if item != "binary get"]
    binary("binary getk", BIN_GETK, b"exp-bin")
    status, body = raw_binary( BIN_GETQ, b"exp-bin")
    record("binary getq", status == BIN_SUCCESS and body.endswith(value))
    binary("binary add", BIN_ADD, b"exp-bin-add", flags_exp, value)
    binary("binary replace", BIN_REPLACE, b"exp-bin", flags_exp, value)
    binary("binary append", BIN_APPEND, b"exp-bin", b"", b"Z")
    binary("binary prepend", BIN_PREPEND, b"exp-bin", b"", b"A")
    incr_extra = struct.pack("!QQI", 1, 1, 0)
    binary("binary incr", BIN_INCREMENT, b"exp-bin-num", incr_extra)
    binary("binary decr", BIN_DECREMENT, b"exp-bin-num", struct.pack("!QQI", 1, 0, 0))
    binary("binary touch", BIN_TOUCH, b"exp-bin", struct.pack("!I", 30))
    binary("binary gat", BIN_GAT, b"exp-bin", struct.pack("!I", 30))
    status, body = raw_binary( BIN_GATQ, b"exp-bin", struct.pack("!I", 30))
    record("binary gatq", status == BIN_SUCCESS and len(body) >= 4)
    binary("binary delete", BIN_DELETE, b"exp-bin")
    binary("binary flush", BIN_FLUSH, b"")

    def quiet_then_get(name: str, opcode: int, key: bytes, extras: bytes, val: bytes, expect: bytes) -> None:
        raw_binary( opcode, key, extras, val)
        status, body = raw_binary( BIN_GET, key)
        record(name, status == BIN_SUCCESS and body.endswith(expect))

    quiet_then_get("binary setq", BIN_SETQ, b"exp-setq", flags_exp, b"q-value", b"q-value")
    quiet_then_get("binary addq", BIN_ADDQ, b"exp-addq", flags_exp, b"a-value", b"a-value")
    raw_binary( BIN_SET, b"exp-replaceq", flags_exp, b"old")
    quiet_then_get("binary replaceq", BIN_REPLACEQ, b"exp-replaceq", flags_exp, b"new-value", b"new-value")
    raw_binary( BIN_SET, b"exp-appendq", flags_exp, b"base")
    quiet_then_get("binary appendq", BIN_APPENDQ, b"exp-appendq", b"", b"Z", b"baseZ")
    raw_binary( BIN_SET, b"exp-prependq", flags_exp, b"base")
    quiet_then_get("binary prependq", BIN_PREPENDQ, b"exp-prependq", b"", b"A", b"Abase")
    planted, _body = raw_binary( BIN_SET, b"exp-deleteq", flags_exp, b"gone")
    if planted == BIN_SUCCESS:
        raw_binary( BIN_DELETEQ, b"exp-deleteq")
        status, _body = raw_binary( BIN_GET, b"exp-deleteq")
        record("binary deleteq", status == BIN_NOT_FOUND)
    raw_binary( BIN_INCREMENT, b"exp-incrq", incr_extra)
    raw_binary( BIN_INCREMENTQ, b"exp-incrq", incr_extra)
    status, body = raw_binary( BIN_INCREMENT, b"exp-incrq", incr_extra)
    record("binary incrq", status == BIN_SUCCESS and body.endswith(b"\x03"))
    raw_binary( BIN_DECREMENTQ, b"exp-incrq", struct.pack("!QQI", 1, 0, 0))
    status, body = raw_binary( BIN_DECREMENT, b"exp-incrq", struct.pack("!QQI", 1, 0, 0))
    record("binary decrq", status == BIN_SUCCESS and body.endswith(b"\x01"))
    planted, _body = raw_binary( BIN_SET, b"exp-flushq", flags_exp, b"flush-me")
    if planted == BIN_SUCCESS:
        raw_binary( BIN_FLUSHQ)
        status, _body = raw_binary( BIN_GET, b"exp-flushq")
        record("binary flushq", status == BIN_NOT_FOUND)
    return successes


class MemcachedDevenvExposureTest(unittest.TestCase):
    container_id = ""

    @classmethod
    def setUpClass(cls) -> None:
        down = _run(["make", "devenv-down"], REPO_ROOT)
        started = _run(["make", "devenv", "sources=memcached"], REPO_ROOT)
        cls._make_output = started.stdout
        cls._down_output = down.stdout
        if started.returncode != 0:
            _run(["make", "devenv-down"], REPO_ROOT)
            raise AssertionError("make devenv sources=memcached failed:\n" + started.stdout)
        listed = _run(
            ["docker", "compose", "ps", "-q", "memcached"],
            DEVENV,
        )
        cls.container_id = listed.stdout.strip().splitlines()[0] if listed.stdout.strip() else ""
        if not cls.container_id:
            _run(["make", "devenv-down"], REPO_ROOT)
            raise AssertionError(
                "make devenv sources=memcached did not start the memcached service:\n"
                + started.stdout
            )

    @classmethod
    def tearDownClass(cls) -> None:
        _run(["make", "devenv-down"], REPO_ROOT)
        for name in ("docker-compose.yaml", "conf.tmp", ".env"):
            path = DEVENV / name
            if path.exists() and name != "docker-compose.yaml":
                path.unlink()
        # docker-compose.yaml is generated by the devenv script and gitignored.
        generated = DEVENV / "docker-compose.yaml"
        if generated.exists():
            generated.unlink()

    def test_non_loopback_memcached_rejects_unauthenticated_key_operations(self) -> None:
        bindings = _docker_port_bindings(self.container_id)
        targets = non_loopback_targets(bindings)
        if not targets:
            running = _run(
                ["docker", "inspect", "-f", "{{.State.Running}}", self.container_id],
                REPO_ROOT,
            )
            self.assertEqual(
                running.stdout.strip(),
                "true",
                "memcached container is not running, so an empty publish list is not evidence",
            )
            return

        reached = False
        successes: list[str] = []
        unreachable: list[str] = []
        for host, port, zone in targets:
            try:
                found = unauthenticated_successes(host, port, zone)
            except OSError as exc:
                unreachable.append(f"{host}:{port} ({exc})")
                continue
            reached = True
            for name in found:
                successes.append(f"{host}:{port} {name}")

        self.assertEqual(
            successes,
            [],
            "unauthenticated Memcached commands succeeded on a non-loopback address:\n"
            + "\n".join(successes),
        )
        self.assertTrue(
            reached,
            "11211 is published off loopback but no non-loopback connection completed, "
            "so authentication was not exercised. Unreachable targets:\n"
            + "\n".join(unreachable),
        )


if __name__ == "__main__":
    unittest.main()
