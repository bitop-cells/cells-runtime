#!/usr/bin/env python3
"""Compare two fresh offline builds with the pinned ARM64 builder."""

import argparse
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import tempfile
import time

import build


def docker_client():
    env = {k: v for k, v in os.environ.items() if not k.startswith(("DOCKER_", "CELLS_"))}
    context = "desktop-linux" if os.uname().sysname == "Darwin" else "default"
    endpoint = subprocess.check_output(
        ["docker", "context", "inspect", context, "--format", "{{.Endpoints.docker.Host}}"],
        env=env, text=True, timeout=10,
    ).strip()
    if not endpoint.startswith("unix:///"):
        raise ValueError("use a local Docker engine")
    return ["docker", "--host", endpoint], env


def builder(client, env, args, timeout=180):
    # A timeout terminates the Docker client. An already-created container
    # belongs to the daemon and may still be running with the output mounted.
    token = secrets.token_hex(16)
    name, label = "cells-dev-" + token, "cells.development=" + token
    try:
        subprocess.run([
            *client, "run", "--rm", "--name", name, "--label", label, *args,
        ], env=env, check=True, timeout=timeout)
    except BaseException:
        query = [*client, "ps", "-aq", "--no-trunc",
                 "--filter", f"name=^/{name}$", "--filter", "label=" + label]
        # Cover a delayed daemon-side create and a race with --rm. A failed
        # inspection must never be treated as proof of absence.
        found = None
        for _ in range(6):
            owned = subprocess.check_output(query, env=env, timeout=5, text=True).strip()
            if owned:
                if not re.fullmatch("[a-f0-9]{64}", owned) or found not in (None, owned):
                    raise RuntimeError("ambiguous development builder identity")
                found = owned
                subprocess.run([*client, "rm", "-fv", owned], env=env, timeout=8,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.25)
        if subprocess.check_output(query, env=env, timeout=5).strip():
            raise RuntimeError(f"development builder still present: {name}")
        raise


def publish(output, drive, proof):
    output.mkdir(mode=0o700)
    created = []
    try:
        for name, data in (("scratch.ext4.gz", drive), ("manifest.json", proof)):
            path = output / name
            with path.open("xb") as out:
                created.append(path)
                out.write(data)
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        output.rmdir()
        raise


def reproduce(inputs, output):
    if os.getuid() == 0:
        raise ValueError("use an unprivileged account")
    if output.exists() or output.is_symlink():
        raise ValueError("choose a new output directory")
    client, env = docker_client()
    base = build.checked_file(inputs / build.BASE, build.INPUTS[build.BASE])
    tools = build.checked_file(inputs / build.TOOLS, build.INPUTS[build.TOOLS])
    # Expose only the recipe and its two public archives. Each run has a
    # private, empty output directory. No registry access or package manager.
    results = []
    for _ in range(2):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            if ":" in str(root):
                raise ValueError("temporary path contains a mount separator")
            src, dest = root / "in", root / "out"
            src.mkdir()
            dest.mkdir()
            for name, digest in build.RECIPE.items():
                data = Path(build.__file__).with_name(name).read_bytes()
                if build.sha(data) != digest:
                    raise ValueError("development recipe changed")
                (src / name).write_bytes(data)
            (src / build.BASE).write_bytes(base)
            (src / build.TOOLS).write_bytes(tools)
            builder(client, env, [
                "--network=none", "--read-only", "--pull=never",
                "--platform=linux/arm64", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                "--pids-limit=32", "--memory=2200m", "--memory-swap=2200m",
                "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=1200m",
                "--user", f"{os.getuid()}:{os.getgid()}",
                "-v", f"{src}:/in:ro", "-v", f"{dest}:/out:rw",
                build.BUILDER, "python3", "-BEs", "/in/build.py", "/in", "/out/image",
            ])
            drive = build.verified(dest / "image", build.pad(base))
            proof = build.receipt(build.pad(base))
            results.append((drive, proof))
    if results[0] != results[1]:
        raise ValueError("the two builds did not agree")
    drive, proof = results[0]
    publish(output, drive, proof)
    print("Two offline builds produced identical drives and manifests.")


def interrupted(_signum, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    reproduce(args.inputs, args.output)
