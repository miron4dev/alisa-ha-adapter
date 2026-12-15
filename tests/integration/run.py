"""Orchestrate the real adapter CLI and an external HTTPS runner through Compose."""

import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
REQUIRED = tuple(f"B{i:02}" for i in range(1, 34))


def docker(*args, timeout=60, **kwargs):
    # Never relay Compose diagnostics, CLI output, exception text or raw journals.
    kwargs.setdefault("stderr", subprocess.DEVNULL)
    return subprocess.run(["docker", *args], stdout=subprocess.PIPE,
                          timeout=timeout, **kwargs)


def image_id():
    supplied = os.environ.get("ADAPTER_IMAGE_ID")
    if supplied is None:
        supplied = docker("build", "--platform", "linux/amd64", "--load", "--quiet", ".",
                          timeout=480, check=True).stdout.decode().strip()
    if not re.fullmatch(r"(sha256:)?[0-9a-f]{64}", supplied):
        raise ValueError
    digest = supplied.removeprefix("sha256:")
    image = "sha256:" + digest
    info, = json.loads(docker("image", "inspect", image, check=True).stdout)
    if (info["Id"] != image or info["Os"] != "linux" or info["Architecture"] != "amd64"
            or info["Config"]["User"] != "10001:10001"
            or info["Config"]["Entrypoint"] != ["/usr/local/bin/alisa-ha-adapter"]):
        raise ValueError
    return digest


class Project:
    def __init__(self, digest):
        self.name = "adapter-it-" + secrets.token_hex(8)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_")}
        self.env.update(ADAPTER_HOME="/unused", ADAPTER_IMAGE_ID=digest,
                        MOCK_PASSWORD=secrets.token_hex(32))
        self.stage = "setup"

    def compose(self, *args, **kwargs):
        return docker("compose", "--env-file", "/dev/null", "-p", self.name,
                      "-f", "compose.yaml", "-f", str(HERE / "compose.yaml"), *args,
                      env=self.env, **kwargs)

    def runner(self, action):
        self.stage = action
        result = self.compose("run", "--rm", "-T", "--no-deps", "runner", "python", "-I", "-", action,
                              input=(HERE / "runner.py").read_bytes())
        if result.returncode:
            reason = {10: "certificate", 11: "tls", 12: "dns", 13: "refused",
                      14: "timeout", 15: "assertion"}.get(result.returncode, "runner")
            self.stage += "-" + reason
            raise RuntimeError

    def start(self):
        self.stage = "dependencies"
        self.compose("pull", "--policy", "missing", "fixtures", "runner", "ha-rest", "dialogs",
                     timeout=240, check=True)
        self.stage = "fixtures"
        self.compose("run", "--rm", "-T", "--no-deps", "fixtures",
                     input=(HERE / "fixtures.py").read_bytes(), check=True)
        self.stage = "startup"
        self.compose("up", "--detach", "--no-build", "ha-rest", "dialogs", check=True)
        self.runner("prepare")

    def cli(self, *args, code=0):
        self.stage = "cli"
        result = self.compose("run", "--rm", "-T", "--no-deps",
                              "adapter", *args, stderr=subprocess.PIPE, timeout=20)
        if result.returncode != code:
            raise AssertionError
        return result.stdout + result.stderr

    def close(self):
        # A timed-out "compose run" can outlive its client. Compose may report
        # success while leaving its busy volume behind. Reap only this project's
        # containers and verify Docker actually removed all three resource types.
        label = "label=com.docker.compose.project=" + self.name

        def remaining(*command):
            return docker(*command, "--filter", label, check=True, timeout=10).stdout.split()

        for attempt in range(3):
            if attempt:
                containers = remaining("ps", "-aq", "--no-trunc")
                if containers:
                    docker("container", "rm", "--force", "--volumes", *containers, timeout=15)
            try:
                result = self.compose("down", "--volumes", "--remove-orphans", "--timeout", "3",
                                      timeout=20)
            except subprocess.TimeoutExpired:
                continue
            if (result.returncode == 0 and not remaining("ps", "-aq")
                    and not remaining("volume", "ls", "-q") and not remaining("network", "ls", "-q")):
                return
            time.sleep(attempt + 1)
        raise RuntimeError


def smoke(project):
    project.runner("probe")
    if b"Usage: alisa-ha-adapter" not in project.cli("--help"):
        raise AssertionError
    # Until MIR-33 the production CLI deliberately fails after local validation.
    output = project.cli("check", "--config", "/etc/alisa-ha-adapter/adapter.yaml", code=1)
    if b"Local configuration passed. Live HA checks and HTTPS serving are not implemented yet." not in output:
        raise AssertionError


SCENARIOS = {"smoke": smoke}


def selected():
    names = os.environ.get("SCENARIOS", "full")
    requested = REQUIRED if names == "full" else names.split(",")
    if len(set(requested)) != len(requested) or any(n not in SCENARIOS for n in requested):
        raise ValueError
    return requested


def main():
    start = time.monotonic()
    stage = "missing-or-invalid-scenario"
    name = "suite"
    try:
        requested = selected()
        stage = "image"
        digest = image_id()
        print(f"Testing sha256:{digest}", flush=True)
        for name in requested:
            start = time.monotonic()
            project = Project(digest)
            try:
                project.start()
                project.stage = "scenario"
                SCENARIOS[name](project)
                project.runner("verify")
            finally:
                stage = "teardown"
                project.close()
                stage = project.stage
            print(f"{name} passed {time.monotonic() - start:.2f}s", flush=True)
    except (Exception, KeyboardInterrupt) as error:
        reason = "timeout" if isinstance(error, subprocess.TimeoutExpired) else "failed"
        print(f"{name} {stage} {reason} {time.monotonic() - start:.2f}s", flush=True)
        return 1
    return 0


def interrupt(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    sys.exit(main())
