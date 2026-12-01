#!/usr/bin/env python3
"""Remote clients must not be able to use the devenv Redis block without authenticating.

This is the spec for the open Redis port in devenv/docker/blocks/redis.
It fails while a client on another host can SET, GET, DEL, PUBLISH, or FLUSHALL
through the published port or directly on the server address. It passes once
those commands are refused on both paths.

The official redis:latest image (8.12.0, docker-library commit
e41cf8112292226a063b81737c5478952488da76) compiles Redis with the
protected-mode default changed from on to off. This test builds that
same server and publishes the compose port the way Docker does: an
omitted host address is 0.0.0.0, and a TCP proxy copies bytes to the
server without interpreting them. The client runs in a separate
network namespace, so its address is not loopback.

Commands other than SET, GET, DEL, PUBLISH, and FLUSHALL are not sent.
They reach Redis only after the same auth check in processCommand.
The image entrypoint also loads bundled modules; those modules are not
loaded here and do not change that check.

Run from the repository root:

    python3 devenv/docker/blocks/redis/unauthenticated_remote_access_test.py

The run needs passwordless sudo (network namespaces), gcc, make, curl,
and python3. Set REDIS_SERVER to a redis-server already built from
Redis 8.12.0 with that protected-mode default to skip the build.
"""

import os
import select
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
CREATE = REPO / "devenv" / "create_docker_compose.sh"
REDIS_VERSION = "8.12.0"
REDIS_TARBALL = f"https://github.com/redis/redis/archive/refs/tags/{REDIS_VERSION}.tar.gz"

# Addresses that exist only inside the test namespaces.
PUB = "192.0.2.1"
REDIS_ADDR = "192.0.2.2"
ATTACKER = "192.0.2.3"
PREFIX = "24"

OPERATIONS = (
    ("SET", ("SET", "exposure-key", "exposure-value")),
    ("GET", ("GET", "exposure-key")),
    ("DEL", ("DEL", "exposure-key")),
    ("PUBLISH", ("PUBLISH", "exposure-channel", "exposure-message")),
    ("FLUSHALL", ("FLUSHALL",)),
)


def run(cmd, **kwargs):
    return subprocess.run(cmd, check=True, **kwargs)


def sudo(cmd, **kwargs):
    return run(["sudo", "-n", *cmd], **kwargs)


def redis_server_binary():
    configured = os.environ.get("REDIS_SERVER")
    if configured:
        path = Path(configured)
        if not path.is_file():
            sys.exit(f"REDIS_SERVER does not exist: {path}")
        return path

    root = Path(tempfile.mkdtemp(prefix="redis-image-src-"))
    tarball = root / "redis.tar.gz"
    run(["curl", "-fsSL", "-o", str(tarball), REDIS_TARBALL])
    run(["tar", "-xzf", str(tarball), "-C", str(root), "--strip-components=1"])
    config = (root / "src" / "config.c").read_text()
    needle = 'createBoolConfig("protected-mode", NULL, MODIFIABLE_CONFIG, server.protected_mode, 1, NULL, NULL),'
    patched = needle.replace(", 1, NULL, NULL),", ", 0, NULL, NULL),", 1)
    if needle not in config:
        sys.exit("Redis source does not contain the protected-mode default the official image patches")
    (root / "src" / "config.c").write_text(config.replace(needle, patched, 1))
    run(["make", "-j", str(os.cpu_count() or 2), "MALLOC=libc", "redis-server"], cwd=root)
    binary = root / "src" / "redis-server"
    if not binary.is_file():
        sys.exit("redis-server build did not produce a binary")
    return binary


def generated_compose():
    """Assemble the devenv compose file the way `make devenv sources=redis` does."""
    env = REPO / "devenv"
    previous = {}
    for name in ("docker-compose.yaml", ".env", "conf.tmp"):
        path = env / name
        previous[name] = path.read_bytes() if path.exists() else None
    try:
        run(["bash", str(CREATE), "redis"], cwd=env)
        return (env / "docker-compose.yaml").read_text()
    finally:
        for name, data in previous.items():
            path = env / name
            if data is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(data)


def parse_redis_service(compose):
    services = {}
    current = None
    mode = None
    for raw in compose.splitlines():
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        text = raw.strip()
        if indent == 2 and text.endswith(":"):
            current = text[:-1]
            services[current] = {"image": None, "ports": [], "command": []}
            mode = None
            continue
        if current is None or indent < 4:
            continue
        if mode == "ports" and text.startswith("-"):
            services[current]["ports"].append(text.lstrip("-").strip().strip("\"'"))
            continue
        if mode == "command" and text.startswith("-"):
            services[current]["command"].append(text.lstrip("-").strip().strip("\"'"))
            continue
        mode = None
        if text.startswith("image:"):
            services[current]["image"] = text.split(":", 1)[1].strip().strip("\"'")
        elif text.startswith("command:"):
            value = text.split(":", 1)[1].strip()
            if value:
                services[current]["command"] = value.strip("\"'").split()
            else:
                mode = "command"
        elif text == "ports:":
            mode = "ports"
    redis = services.get("redis")
    if redis is None:
        sys.exit("generated compose has no redis service")
    image = redis["image"] or ""
    if image.split("/")[-1].split(":")[0] != "redis":
        sys.exit(f"redis service image is not the official redis image: {image}")
    if not redis["ports"]:
        sys.exit("redis service publishes no ports")
    return redis


def split_port(spec):
    """Same split as docker/go-connections nat.splitParts for a short port spec."""
    spec = spec.split("/")[0]
    parts = spec.split(":")
    n = len(parts)
    container = parts[-1]
    if n == 1:
        host_ip, host_port = "", ""
    elif n == 2:
        host_ip, host_port = "", parts[0]
    elif n == 3:
        host_ip, host_port = parts[0], parts[1]
    else:
        host_ip, host_port = ":".join(parts[:-2]), parts[-2]
    if host_ip == "":
        # dockerd leaves DefaultIP unset, and bridge port mapping then uses 0.0.0.0.
        host_ip = "0.0.0.0"
    if host_port == "":
        host_port = container
    return host_ip, int(host_port), int(container)


def command_sets(command, option):
    for arg in command:
        if arg == option or arg.startswith(option + "=") or arg.startswith(option + " "):
            return True
    return False


def encode(args):
    body = f"*{len(args)}\r\n".encode()
    for arg in args:
        raw = arg.encode()
        body += f"${len(raw)}\r\n".encode() + raw + b"\r\n"
    return body


def read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def read_line(sock):
    buf = b""
    while not buf.endswith(b"\r\n"):
        chunk = sock.recv(1)
        if not chunk:
            raise EOFError
        buf += chunk
    return buf[:-2]


def read_resp(sock):
    kind = read_exact(sock, 1)
    if kind in (b"+", b"-", b":"):
        return kind + read_line(sock)
    if kind == b"$":
        size = int(read_line(sock))
        if size < 0:
            return b"$-1"
        return kind + read_exact(sock, size + 2)
    if kind == b"*":
        count = int(read_line(sock))
        return [read_resp(sock) for _ in range(count)]
    raise RuntimeError(f"unexpected RESP kind {kind!r}")


def accepted(reply):
    if isinstance(reply, list):
        return True
    return reply[:1] in (b"+", b":", b"$", b"*")


def tcp_proxy(listen_host, listen_port, backend_host, backend_port):
    """Byte-copy TCP proxy, matching docker-proxy's client loop."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((listen_host, listen_port))
    server.listen()
    while True:
        client, _ = server.accept()
        try:
            backend = socket.create_connection((backend_host, backend_port), timeout=3)
        except OSError:
            client.close()
            continue
        sockets = [client, backend]
        try:
            while True:
                readable, _, _ = select.select(sockets, [], [], 5)
                if not readable:
                    break
                closed = False
                for src in readable:
                    dst = backend if src is client else client
                    data = src.recv(65536)
                    if not data:
                        closed = True
                        break
                    dst.sendall(data)
                if closed:
                    break
        except OSError:
            pass
        finally:
            client.close()
            backend.close()


def one_command(host, port, args):
    sock = socket.create_connection((host, port), timeout=3)
    sock.settimeout(3)
    try:
        sock.sendall(encode(args))
        return read_resp(sock)
    finally:
        sock.close()


def role_proxy():
    host_ip, host_port, container_port = sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    tcp_proxy(host_ip, host_port, REDIS_ADDR, container_port)


def role_client():
    host, port = sys.argv[2], int(sys.argv[3])
    failed = False
    for name, args in OPERATIONS:
        try:
            reply = one_command(host, port, args)
        except (ConnectionRefusedError, ConnectionResetError, EOFError) as exc:
            print(f"{name}: refused ({type(exc).__name__})")
            continue
        except (TimeoutError, OSError) as exc:
            print(f"{name}: harness could not reach Redis ({type(exc).__name__})")
            return 2
        if accepted(reply):
            print(f"{name}: ACCEPTED reply {reply!r}")
            failed = True
        else:
            print(f"{name}: refused {reply!r}")
    return 1 if failed else 0


def role_local_config():
    port = int(sys.argv[2])
    reply = one_command("127.0.0.1", port, ("CONFIG", "GET", "protected-mode"))
    sys.stdout.buffer.write(repr(reply).encode() + b"\n")
    return 0


def ns_exec(name, *cmd):
    return ["ip", "netns", "exec", name, *cmd]


def bridge_calls_iptables():
    return subprocess.run(
        ["sysctl", "-n", "net.bridge.bridge-nf-call-iptables"],
        check=False,
        capture_output=True,
        text=True,
    ).stdout.strip()


BRIDGE_NF = None


def prepare_namespaces():
    # Bridged packets are otherwise filtered by the host's iptables FORWARD
    # policy, which drops them before they reach Redis. The setting is restored
    # after the test.
    global BRIDGE_NF
    BRIDGE_NF = bridge_calls_iptables()
    sudo(["sysctl", "-w", "net.bridge.bridge-nf-call-iptables=0"], stdout=subprocess.DEVNULL)
    sudo(["ip", "link", "add", "br-redis-test", "type", "bridge"])
    sudo(["ip", "link", "set", "br-redis-test", "up"])
    for name, addr in (("pub", PUB), ("redis", REDIS_ADDR), ("atk", ATTACKER)):
        sudo(["ip", "netns", "add", name])
        sudo(["ip", "link", "add", f"v-{name}", "type", "veth", "peer", "name", f"v-{name}-br"])
        sudo(["ip", "link", "set", f"v-{name}", "netns", name])
        sudo(["ip", "link", "set", f"v-{name}-br", "master", "br-redis-test"])
        sudo(["ip", "link", "set", f"v-{name}-br", "up"])
        sudo(ns_exec(name, "ip", "link", "set", "lo", "up"))
        sudo(ns_exec(name, "ip", "link", "set", f"v-{name}", "up"))
        sudo(ns_exec(name, "ip", "addr", "add", f"{addr}/{PREFIX}", "dev", f"v-{name}"))


def cleanup_namespaces():
    for cmd in (
        ["ip", "netns", "delete", "pub"],
        ["ip", "netns", "delete", "redis"],
        ["ip", "netns", "delete", "atk"],
        ["ip", "link", "delete", "br-redis-test"],
    ):
        subprocess.run(["sudo", "-n", *cmd], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if BRIDGE_NF in {"0", "1"}:
        subprocess.run(
            ["sudo", "-n", "sysctl", "-w", f"net.bridge.bridge-nf-call-iptables={BRIDGE_NF}"],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--proxy":
        role_proxy()
        return
    if len(sys.argv) > 1 and sys.argv[1] == "--client":
        sys.exit(role_client())
    if len(sys.argv) > 1 and sys.argv[1] == "--local-config":
        sys.exit(role_local_config())

    binary = redis_server_binary()
    service = parse_redis_service(generated_compose())
    host_ip, host_port, container_port = split_port(service["ports"][0])
    command = list(service["command"])
    if command and command[0] in {"redis-server", "/usr/local/bin/redis-server"}:
        command = command[1:]
    data = Path(tempfile.mkdtemp(prefix="redis-data-"))
    # Redis creates the log itself. A precreated file in a sticky directory is
    # rejected by the kernel's protected_regular check.
    log = data / "redis.log"
    argv = [str(binary), *command, "--port", str(container_port), "--dir", str(data)]
    if not command_sets(command, "--daemonize"):
        argv.extend(["--daemonize", "yes", "--logfile", str(log)])

    cleanup_namespaces()
    prepare_namespaces()
    proxy = None
    try:
        sudo(ns_exec("redis", *argv))
        deadline = time.time() + 10
        ready = False
        while time.time() < deadline:
            probe = subprocess.run(
                ["sudo", "-n", *ns_exec("redis", "python3", str(Path(__file__).resolve()), "--local-config", str(container_port))],
                check=False,
                capture_output=True,
            )
            if probe.returncode == 0:
                ready = True
                local_reply = probe.stdout.decode()
                break
            time.sleep(0.2)
        if not ready:
            logged = log.read_text()[-2000:] if log.exists() else ""
            sys.exit("redis did not accept a local connection\n" + logged)
        if not command_sets(command, "--protected-mode") and not command_sets(command, "--requirepass"):
            # RESP bulk for the value "no", as printed by repr().
            if "$no\\r\\n" not in local_reply:
                sys.exit(
                    "redis-server protected-mode default is not off, so it is not the official image this block runs: "
                    + local_reply
                )
            print(f"local protected-mode config: {local_reply.strip()}")

        proxy = subprocess.Popen(
            ["sudo", "-n", *ns_exec("pub", "python3", str(Path(__file__).resolve()), "--proxy", host_ip, str(host_port), str(container_port))]
        )
        time.sleep(0.3)
        print("published port:")
        client = subprocess.run(
            ["sudo", "-n", *ns_exec("atk", "python3", str(Path(__file__).resolve()), "--client", PUB, str(host_port))],
            check=False,
        )
        print(f"published port result: {client.returncode}")
        print("direct server address:")
        direct = subprocess.run(
            ["sudo", "-n", *ns_exec("atk", "python3", str(Path(__file__).resolve()), "--client", REDIS_ADDR, str(container_port))],
            check=False,
        )
        print(f"direct container address result: {direct.returncode}")
        print("--- redis log ---")
        print(log.read_text()[-4000:] if log.exists() else "")
        if client.returncode == 2 or direct.returncode == 2:
            sys.exit(2)
        if client.returncode != 0 or direct.returncode != 0:
            sys.exit(1)
    finally:
        if proxy is not None:
            proxy.terminate()
            try:
                proxy.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proxy.kill()
        subprocess.run(["sudo", "-n", "ip", "netns", "exec", "redis", "pkill", "-x", "redis-server"], check=False)
        cleanup_namespaces()


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        sys.exit(f"command failed: {exc.cmd}")
