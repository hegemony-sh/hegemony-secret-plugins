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

Extra arguments after ``--`` go to pytest::

    uv run python scripts/run_integration.py vault --image hashicorp/vault:1.21 -- -k discovery
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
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
class Backend:
    """How to start one backend's dev server and what its tests are told."""

    default_image: str
    container_port: int
    health_path: str
    test_path: str
    address_env: str
    container_env: dict[str, str] = field(default_factory=dict)
    test_env: dict[str, str] = field(default_factory=dict)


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


def _wait_healthy(url: str, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    last_error = "no answer"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:  # noqa: S310 - loopback URL we built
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
        "--startup-timeout", type=float, default=60.0, help="seconds to wait for the server"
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
    container = f"hegemony-it-{args.backend}-{uuid.uuid4().hex[:8]}"

    env_args: list[str] = []
    for key, value in backend.container_env.items():
        env_args += ["-e", f"{key}={value}"]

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
        address = f"http://127.0.0.1:{port}"
        _wait_healthy(address + backend.health_path, args.startup_timeout)
        print(f"{image} is up at {address}", flush=True)

        test_env = {
            **os.environ,
            **backend.test_env,
            backend.address_env: address,
            "HEGEMONY_IT_IMAGE": image,
        }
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
