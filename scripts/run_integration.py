# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Run a backend's integration tests against a throwaway server in a container.

Starts the server image in Docker on a free local port, waits until it answers,
runs the backend's tests in ``tests/integration/`` against it, and removes the
container, whatever the outcome. CI and ``task test:integration:*`` both call
this script, so a run on a laptop is the run CI does.

    uv run python scripts/run_integration.py vault --image hashicorp/vault:1.21
    uv run python scripts/run_integration.py openbao --image openbao/openbao:2.7
    uv run python scripts/run_integration.py vaultwarden --image vaultwarden/server:1.37.5
    uv run python scripts/run_integration.py infisical --image infisical/infisical:v0.167.23

The Bitwarden CLI only talks to https:// servers, so Vaultwarden gets a certificate
made for the run, and its tests are told which CA file to trust.

Infisical needs PostgreSQL and Redis: they run as sidecar containers on a Docker
network made for the run, and the server gets encryption keys made for the run.

Extra arguments after ``--`` go to pytest::

    uv run python scripts/run_integration.py vault --image hashicorp/vault:1.21 -- -k discovery
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The dev servers' root token. Plainly fake on purpose (CONTRIBUTING.md, "Test
# fixtures"): the server lives only for the test run and listens on loopback.
DEV_ROOT_TOKEN = "dev-root"


@dataclass(frozen=True)
class Sidecar:
    """A service the server needs, reached on the run's network by ``alias``."""

    alias: str
    image: str
    env: dict[str, str] = field(default_factory=dict)
    # Run in the container until it succeeds before the server starts.
    ready_cmd: tuple[str, ...] = ()


@dataclass(frozen=True)
class Backend:
    """How to start one backend's dev server and what its tests are told."""

    default_image: str
    container_port: int
    health_path: str
    test_path: str
    address_env: str
    container_env: dict[str, str] = field(default_factory=dict)
    test_env: dict[str, str] = field(default_factory=dict)
    # Serve https with a certificate made for the run, mounted at /tls; the tests
    # get the certificate's path in ca_env.
    tls: bool = False
    ca_env: str = ""
    sidecars: tuple[Sidecar, ...] = ()
    # Container variables set to a fresh random hex key for each run.
    random_keys: tuple[str, ...] = ()
    startup_timeout: float = 60.0


BACKENDS: dict[str, Backend] = {
    "vault": Backend(
        default_image="hashicorp/vault:latest",
        container_port=8200,
        health_path="/v1/sys/health",
        test_path="tests/integration/test_vault_integration.py",
        address_env="HEGEMONY_IT_VAULT_ADDR",
        container_env={"VAULT_DEV_ROOT_TOKEN_ID": DEV_ROOT_TOKEN},
        test_env={"HEGEMONY_IT_VAULT_FLAVOR": "vault", "HEGEMONY_IT_VAULT_TOKEN": DEV_ROOT_TOKEN},
    ),
    "openbao": Backend(
        default_image="openbao/openbao:latest",
        container_port=8200,
        health_path="/v1/sys/health",
        test_path="tests/integration/test_vault_integration.py",
        address_env="HEGEMONY_IT_VAULT_ADDR",
        container_env={"BAO_DEV_ROOT_TOKEN_ID": DEV_ROOT_TOKEN},
        test_env={"HEGEMONY_IT_VAULT_FLAVOR": "openbao", "HEGEMONY_IT_VAULT_TOKEN": DEV_ROOT_TOKEN},
    ),
    "vaultwarden": Backend(
        default_image="vaultwarden/server:latest",
        container_port=80,
        health_path="/alive",
        test_path="tests/integration/test_bitwarden_integration.py",
        address_env="HEGEMONY_IT_VAULTWARDEN_ADDR",
        container_env={
            "ROCKET_TLS": '{certs="/tls/tls.crt",key="/tls/tls.key"}',
            # Keep everything in memory: the server lives for one run.
            "I_REALLY_WANT_VOLATILE_STORAGE": "true",
            # The tests sign up and log in several accounts within seconds.
            "LOGIN_RATELIMIT_MAX_BURST": "1000",
            "ADMIN_RATELIMIT_MAX_BURST": "1000",
        },
        tls=True,
        ca_env="HEGEMONY_IT_VAULTWARDEN_CA",
    ),
    "infisical": Backend(
        default_image="infisical/infisical:latest",
        container_port=8080,
        health_path="/api/status",
        test_path="tests/integration/test_infisical_integration.py",
        address_env="HEGEMONY_IT_INFISICAL_ADDR",
        container_env={
            "NODE_ENV": "production",
            # The database lives only for the run, on the run's own network.
            "DB_CONNECTION_URI": "postgres://infisical:infisical@db:5432/infisical",
            "REDIS_URL": "redis://redis:6379",
            "SITE_URL": "http://localhost:8080",
            "TELEMETRY_ENABLED": "false",
        },
        random_keys=("ENCRYPTION_KEY", "AUTH_SECRET"),
        sidecars=(
            Sidecar(
                alias="db",
                image="postgres:14-alpine",
                env={
                    "POSTGRES_USER": "infisical",
                    "POSTGRES_PASSWORD": "infisical",
                    "POSTGRES_DB": "infisical",
                },
                ready_cmd=("pg_isready", "--username=infisical", "--host=127.0.0.1"),
            ),
            Sidecar(alias="redis", image="redis:7-alpine", ready_cmd=("redis-cli", "ping")),
        ),
        # The first start runs every database migration.
        startup_timeout=300.0,
    ),
}


def _docker(*args: str, capture: bool = False) -> str:
    result = subprocess.run(
        ["docker", *args],
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else None,
    )
    return (result.stdout or "").strip()


def _host_port(container: str, container_port: int) -> int:
    ports = json.loads(
        _docker("inspect", "--format", "{{json .NetworkSettings.Ports}}", container, capture=True)
    )
    bindings = ports.get(f"{container_port}/tcp") or []
    for binding in bindings:
        if binding.get("HostIp") in ("127.0.0.1", "0.0.0.0", ""):
            return int(binding["HostPort"])
    raise RuntimeError(f"container {container} publishes no port for {container_port}/tcp")


def _wait_ready(container: str, command: tuple[str, ...], timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            result = subprocess.run(
                ["docker", "exec", container, *command],
                check=False,
                capture_output=True,
                timeout=remaining,
            )
        except subprocess.TimeoutExpired:
            break
        if result.returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError(f"{container} did not become ready in {timeout_s:.0f}s")


def _make_certificate(directory: Path) -> Path:
    """A self-signed certificate for localhost, valid for two days; returns its path."""
    certificate = directory / "tls.crt"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-keyout",
            str(directory / "tls.key"),
            "-out",
            str(certificate),
        ],
        check=True,
        capture_output=True,
    )
    return certificate


def _wait_healthy(url: str, timeout_s: float, ca_file: Path | None = None) -> None:
    deadline = time.monotonic() + timeout_s
    last_error = "no answer"
    context = ssl.create_default_context(cafile=str(ca_file)) if ca_file else None
    # Loopback: never through a proxy the environment may set.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
    )
    while time.monotonic() < deadline:
        try:
            with opener.open(url, timeout=2) as response:
                if response.status == 200:
                    return
                last_error = f"HTTP {response.status}"
        except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
            last_error = str(e)
        time.sleep(0.5)
    raise RuntimeError(f"server at {url} did not become healthy in {timeout_s:.0f}s: {last_error}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("backend", choices=sorted(BACKENDS))
    parser.add_argument(
        "--image", help="container image to test against (default: the backend's latest)"
    )
    parser.add_argument(
        "--startup-timeout",
        type=float,
        default=None,
        help="seconds to wait for the server (default: the backend's own, 60 for most)",
    )
    # Split off what follows "--" by hand: with a "*" positional, argparse before
    # Python 3.13 rejects "--image X -- -k name" as unrecognized arguments.
    argv = sys.argv[1:] if argv is None else argv
    pytest_args: list[str] = []
    if "--" in argv:
        split = argv.index("--")
        argv, pytest_args = argv[:split], argv[split + 1 :]
    args = parser.parse_args(argv)

    backend = BACKENDS[args.backend]
    image = args.image or backend.default_image

    env_args: list[str] = []
    for key, value in backend.container_env.items():
        env_args += ["-e", f"{key}={value}"]
    for key in backend.random_keys:
        # 16 random bytes as hex: the shape Infisical's ENCRYPTION_KEY wants.
        env_args += ["-e", f"{key}={secrets.token_hex(16)}"]
    with tempfile.TemporaryDirectory(prefix="hegemony-it-tls-") as tls_dir:
        certificate = _make_certificate(Path(tls_dir)) if backend.tls else None
        if certificate is not None:
            env_args += ["--volume", f"{tls_dir}:/tls:ro"]
        return _run(args.backend, backend, image, env_args, certificate, pytest_args, args)


def _run(
    name: str,
    backend: Backend,
    image: str,
    env_args: list[str],
    certificate: Path | None,
    pytest_args: list[str],
    args: argparse.Namespace,
) -> int:
    container = f"hegemony-it-{name}-{uuid.uuid4().hex[:8]}"
    startup_timeout = (
        backend.startup_timeout if args.startup_timeout is None else args.startup_timeout
    )
    sidecars: list[str] = []
    network_args: list[str] = []
    if backend.sidecars:
        network = container
        _docker("network", "create", network, capture=True)
        network_args = ["--network", network]
    try:
        for sidecar in backend.sidecars:
            sidecar_name = f"{container}-{sidecar.alias}"
            sidecars.append(sidecar_name)
            print(f"Starting {sidecar.image} as {sidecar_name}", flush=True)
            sidecar_env = [arg for k, v in sidecar.env.items() for arg in ("-e", f"{k}={v}")]
            _docker(
                "run",
                "--detach",
                "--name",
                sidecar_name,
                *network_args,
                "--network-alias",
                sidecar.alias,
                *sidecar_env,
                sidecar.image,
                capture=True,
            )
        for sidecar, sidecar_name in zip(backend.sidecars, sidecars, strict=True):
            if sidecar.ready_cmd:
                _wait_ready(sidecar_name, sidecar.ready_cmd, startup_timeout)
        return _run_server(
            backend,
            image,
            container,
            env_args + network_args,
            certificate,
            pytest_args,
            startup_timeout,
        )
    finally:
        for sidecar_name in sidecars:
            subprocess.run(
                ["docker", "rm", "--force", sidecar_name], check=False, capture_output=True
            )
        if network_args:
            subprocess.run(["docker", "network", "rm", container], check=False, capture_output=True)


def _run_server(
    backend: Backend,
    image: str,
    container: str,
    env_args: list[str],
    certificate: Path | None,
    pytest_args: list[str],
    startup_timeout: float,
) -> int:
    print(f"Starting {image} as {container}", flush=True)
    _docker(
        "run",
        # No --rm: a server that exits at startup must keep its log until the
        # failure path has printed it; the finally block removes the container.
        "--detach",
        "--name",
        container,
        # Loopback only, on a port Docker picks: nothing outside the host reaches
        # the dev server, and parallel runs do not collide.
        "--publish",
        f"127.0.0.1::{backend.container_port}",
        *env_args,
        image,
        capture=True,
    )
    try:
        port = _host_port(container, backend.container_port)
        # "localhost", the name the run's certificate is made for.
        address = f"https://localhost:{port}" if certificate else f"http://127.0.0.1:{port}"
        _wait_healthy(address + backend.health_path, startup_timeout, certificate)
        print(f"{image} is up at {address}", flush=True)

        test_env = {
            **os.environ,
            **backend.test_env,
            backend.address_env: address,
            "HEGEMONY_IT_IMAGE": image,
        }
        if certificate is not None:
            test_env[backend.ca_env] = str(certificate)
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                backend.test_path,
                "-v",
                "--tb=short",
                *pytest_args,
            ],
            cwd=ROOT,
            env=test_env,
            check=False,
        )
        return result.returncode
    except Exception:
        # The server's own log is the first thing to read when it never came up.
        subprocess.run(["docker", "logs", "--tail", "50", container], check=False)
        raise
    finally:
        subprocess.run(["docker", "rm", "--force", container], check=False, capture_output=True)


if __name__ == "__main__":
    sys.exit(main())
