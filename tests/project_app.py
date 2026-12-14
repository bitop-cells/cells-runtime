#!/usr/bin/env python3
"""RC26 isolated application acceptance driver.

Provisions a throwaway PostgreSQL 17 cluster that listens only on a private
Unix socket (no TCP), seeds disposable rows, runs the ignored Rust integration
test tests/project_app.rs against it, then destroys the cluster. The crate may
not launch host programs, so this driver runs every real psql process for the
test, on request over a second private Unix socket. Nothing here touches a
network beyond ephemeral loopback, a live host or a credential.

The whole run, including PostgreSQL, psql and cargo, executes in an OS sandbox
that refuses every non-loopback network connection (sandbox-exec on macOS, a
private network namespace on Linux). The driver proves the sandbox is in force
before it starts and that it leaves no temporary files or server behind.

Usage: python3 -B tests/project_app.py
PostgreSQL 17 binaries come from CELLS_PG_BIN if set, otherwise from PATH.
"""
import errno
import json
import os
import queue
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading

SANDBOXED = "CELLS_APP_SANDBOXED"
PREFIX = "rc26-"
CRATE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PORT = "5432"  # only names the socket file; TCP is disabled
SEED = """
create role app login;
create database app;
\\connect app
create table items (id int primary key, name text not null);
insert into items values
  (1, 'disposable-alpha'), (2, 'disposable-beta'), (3, 'disposable-gamma');
grant select on items to app;
"""


def clean_env(pg_bin):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG")}
    env.update(
        PATH=pg_bin + os.pathsep + env.get("PATH", ""),
        PSQLRC="/dev/null",
        LC_ALL="C",
        TZ="UTC",
    )
    return env


def run(args, env, timeout=60, stdin=None):
    return subprocess.run(
        args, env=env, input=stdin, text=True, check=True, timeout=timeout,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    ).stdout


def client(psql, port, app):
    """psql as a guest would run it: TCP to its own loopback shim port."""
    return [psql, "-X", "-q", "-A", "-t", "-w", "-v", "ON_ERROR_STOP=1", "-d",
            "host=127.0.0.1 port=%d dbname=app user=app application_name=%s "
            "sslmode=disable gssencmode=disable connect_timeout=3" % (int(port), app)]


def bounded(args, env):
    try:
        p = subprocess.run(args, env=env, text=True, timeout=10,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)
        return {"ok": p.returncode == 0, "out": p.stdout, "err": p.stderr}
    except subprocess.TimeoutExpired:
        return {"ok": False, "out": "", "err": "timed out"}


def session(conn, lines, args, env):
    """One open psql session; ask/end requests arrive on the same connection."""
    proc = subprocess.Popen(args + ["-f", "-"], env=env, text=True, bufsize=1,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=sys.stderr)
    out = queue.Queue()

    def pump():
        for line in proc.stdout:
            out.put(line.rstrip("\n"))
        out.put(None)

    threading.Thread(target=pump, daemon=True).start()
    reply(conn, {"ok": True})
    try:
        for raw in lines:
            req = json.loads(raw)
            if req["op"] == "ask":
                try:
                    proc.stdin.write(req["sql"] + "\n")
                    proc.stdin.flush()
                    line = out.get(timeout=5)
                except (BrokenPipeError, OSError, queue.Empty):
                    line = None
                reply(conn, {"line": line})
            elif req["op"] == "end":
                try:
                    status = proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    status = None
                reply(conn, {"status": status})
                return
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)


def reply(conn, value):
    conn.sendall((json.dumps(value) + "\n").encode())


def serve(path, psql, sock, env, stop):
    """Answers the Rust test's psql requests on a private Unix socket."""
    observer = [psql, "-X", "-q", "-A", "-t", "-w", "-h", sock, "-p", PORT,
                "-U", "cells_admin", "-d", "postgres", "-c"]
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(8)
    server.settimeout(0.1)

    def handle(conn):
        with conn:
            conn.settimeout(60)
            lines = conn.makefile("r", encoding="utf-8")
            for raw in lines:
                req = json.loads(raw)
                if req["op"] == "run":
                    reply(conn, bounded(client(psql, req["port"], req["app"])
                                        + ["-c", req["sql"]], env))
                elif req["op"] == "observe":
                    reply(conn, bounded(observer + [req["sql"]], env))
                elif req["op"] == "session":
                    session(conn, lines, client(psql, req["port"], req["app"]), env)
                    return

    while not stop.is_set():
        try:
            conn, _ = server.accept()
        except socket.timeout:
            continue
        threading.Thread(target=handle, args=(conn,), daemon=True).start()
    server.close()


def pg_bin():
    if os.environ.get("CELLS_PG_BIN"):
        return os.path.abspath(os.environ["CELLS_PG_BIN"])
    found = shutil.which("postgres")
    if not found:
        sys.exit("PostgreSQL 17 not found: put its bin directory on PATH or set CELLS_PG_BIN")
    return os.path.dirname(os.path.realpath(found))


def sandbox(script=__file__):
    """Re-executes this driver where only loopback and Unix sockets work."""
    if os.environ.get(SANDBOXED) == "1":
        return
    argv = [sys.executable, "-B", os.path.abspath(script)] + sys.argv[1:]
    env = dict(os.environ, **{SANDBOXED: "1"})
    if sys.platform == "darwin":
        profile = ("(version 1)(allow default)(deny network-outbound (remote ip))"
                   '(allow network-outbound (remote ip "localhost:*"))')
        os.execvpe("sandbox-exec", ["sandbox-exec", "-p", profile] + argv, env)
    if sys.platform.startswith("linux") and shutil.which("unshare") and shutil.which("ip"):
        os.execvpe("unshare", ["unshare", "--user", "--map-root-user", "--net", "--",
                               "sh", "-c", 'ip link set lo up && exec "$@"', "sh"] + argv, env)
    sys.exit("no network sandbox available (need sandbox-exec, or unshare and ip)")


def prove_sandbox():
    """A non-loopback send must be refused locally before any packet leaves."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.sendto(b"rc26", ("192.0.2.1", 9))  # TEST-NET-1, never routed
    except OSError as e:
        if e.errno not in (errno.EPERM, errno.EACCES, errno.ENETUNREACH):
            raise
    else:
        sys.exit("network sandbox is not in force")
    finally:
        probe.close()
    print("network sandbox in force: only loopback and Unix sockets", flush=True)


def leftovers():
    tmp = tempfile.gettempdir()
    return {n for n in os.listdir(tmp) if n.startswith(PREFIX)}


def main():
    sandbox()
    prove_sandbox()
    before = leftovers()
    try:
        run_acceptance(pg_bin())
    finally:
        retained = leftovers() - before
        if retained:
            sys.exit("temporary assets retained: %s" % sorted(retained))
    print("no temporary assets retained", flush=True)


def run_acceptance(pg_bin, *, crate=CRATE):
    env = clean_env(pg_bin)
    version = run([os.path.join(pg_bin, "postgres"), "--version"], env)
    if " 17." not in version:
        sys.exit("expected PostgreSQL 17, got " + version.strip())
    psql = os.path.join(pg_bin, "psql")

    # Short private path: Unix socket names are limited to ~104 bytes on macOS.
    root = tempfile.mkdtemp(prefix=PREFIX)
    data = os.path.join(root, "data")
    sock = os.path.join(root, "s")
    log = os.path.join(root, "log")
    os.chmod(root, 0o700)
    os.mkdir(sock, 0o700)
    started = False
    try:
        run([os.path.join(pg_bin, "initdb"), "-D", data, "-U", "cells_admin",
             "--auth-local=trust", "--auth-host=reject", "-E", "UTF8",
             "--locale=C", "--no-instructions"], env, timeout=120)
        with open(os.path.join(data, "pg_hba.conf"), "w") as f:
            f.write("local app app trust\nlocal all cells_admin trust\n")
        with open(os.path.join(data, "postgresql.conf"), "a") as f:
            f.write(
                "\nlisten_addresses = ''\n"
                "unix_socket_directories = '%s'\n"
                "unix_socket_permissions = 0700\n"
                "port = %s\nfsync = off\nmax_connections = 20\n" % (sock, PORT)
            )
        run([os.path.join(pg_bin, "pg_ctl"), "-D", data, "-l", log,
             "-w", "-t", "30", "start"], env)
        started = True
        admin = [psql, "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", sock,
                 "-p", PORT, "-U", "cells_admin"]
        run(admin + ["-d", "postgres", "-f", "-"], env, stdin=SEED)
        listen = run(admin + ["-d", "postgres", "-At", "-c",
                              "show listen_addresses"], env).strip()
        if listen != "":
            sys.exit("PostgreSQL must not listen on TCP: %r" % listen)
        if stat.S_IMODE(os.stat(sock).st_mode) != 0o700:
            sys.exit("socket directory must be private")
        print("PostgreSQL ready on private socket only:", sock, flush=True)

        launcher = os.path.join(root, "launch")
        stop = threading.Event()
        server = threading.Thread(target=serve, args=(launcher, psql, sock, env, stop))
        server.start()

        test_env = dict(env)
        test_env.update(
            CARGO_NET_OFFLINE="true",
            CARGO_PROFILE_DEV_DEBUG="0",
            CARGO_INCREMENTAL="0",
            CELLS_PG_SOCKET=sock,
            CELLS_PG_LAUNCHER=launcher,
        )
        try:
            result = subprocess.run(
                ["cargo", "test", "--locked", "--test", "project_app", "--", "--ignored",
                 "--exact", "isolated_application_acceptance", "--nocapture"],
                cwd=crate, env=test_env, text=True, timeout=900,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            )
        finally:
            stop.set()
            server.join(timeout=10)
        print(result.stdout, end="")
        if result.returncode != 0 or "test result: ok. 1 passed; 0 failed;" not in result.stdout:
            with open(log) as f:
                print("--- postgres log ---\n" + f.read()[-4000:])
            sys.exit("application acceptance failed")
    finally:
        if started:
            ctl = [os.path.join(pg_bin, "pg_ctl"), "-D", data]
            subprocess.run(ctl + ["-m", "immediate", "-w", "-t", "30", "stop"],
                           env=env, timeout=60, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            status = subprocess.run(ctl + ["status"], env=env, timeout=30,
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL).returncode
            if status != 3:
                sys.exit("PostgreSQL still running after stop (pg_ctl status %d)" % status)
        shutil.rmtree(root, ignore_errors=True)
        if os.path.exists(root):
            sys.exit("temporary directory retained: " + root)


if __name__ == "__main__":
    main()
