#!/usr/bin/env python3
"""Scripted terminal session for the k9s demo recording.

Runs bash in a pseudo-terminal, types commands and k9s keystrokes at a
human pace, and relays the screen to stdout, which asciinema records.
"""
import fcntl
import os
import pty
import select
import struct
import sys
import termios
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COLS, ROWS = 140, 38


def environment():
    home = ROOT / "output/demo/k9s-home"
    config = home / "config/k9s"
    config.mkdir(parents=True, exist_ok=True)
    (config / "config.yaml").write_text(
        "k9s:\n  skipLatestRevCheck: true\n  ui:\n    noIcons: true\n"
        "  logger:\n    tail: 60\n    sinceSeconds: -1\n")
    # Shift-Z sends the test hook's signal; the container layer blocks an
    # interactive bash (job control), so no shell is opened in the pod.
    (config / "plugins.yaml").write_text(
        "plugins:\n  sandsmith-attack:\n    shortCut: Shift-Z\n    description: Inject attack\n"
        "    scopes: [pods]\n    command: kubectl\n    background: true\n    confirm: false\n"
        "    args: [exec, --context, $CONTEXT, -n, $NAMESPACE, $NAME, --, sh, -c, kill -USR2 1]\n")
    bin_dir = home / "bin"
    bin_dir.mkdir(exist_ok=True)
    sandsmith = os.environ.get("BIN", str(ROOT / "output/sandsmith-v81"))  # the binary setup.sh checked
    for name, target in [("sandsmith", sandsmith), ("k9s", ROOT / "output/_toolchain/demo/k9s")]:
        link = bin_dir / name
        link.unlink(missing_ok=True)
        link.symlink_to(target)
    env = {
        "HOME": str(home), "TERM": "xterm-256color", "LANG": "C.UTF-8",
        "KUBECONFIG": str(ROOT / "output/_toolchain/k8s/kubeconfig"),
        "PATH": f"{bin_dir}:{ROOT / 'output/_toolchain/k8s'}:/usr/bin:/bin",
        "XDG_CONFIG_HOME": str(home / "config"), "XDG_STATE_HOME": str(home / "state"),
        "XDG_DATA_HOME": str(home / "data"), "XDG_CACHE_HOME": str(home / "cache"),
        "PS1": r"\[\e[1;32m\]demo\[\e[0m\]$ ",
    }
    return env


def main():
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(ROOT)
        os.execve("/bin/bash", ["bash", "--norc", "--noprofile", "-i"], environment())
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    done = threading.Event()

    def relay():
        while not done.is_set():
            ready, _, _ = select.select([fd], [], [], 0.1)
            if ready:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    break
                if not data:
                    break
                sys.stdout.buffer.write(data)
                sys.stdout.flush()

    reader = threading.Thread(target=relay, daemon=True)
    reader.start()

    def keys(text, pause=0.0):
        os.write(fd, text.encode())
        time.sleep(pause)

    def type_line(text, pause=1.5):
        for ch in text:
            keys(ch, 0.035)
        keys("\r", pause)

    def k9s_filter(name):
        keys("\x1b", 0.6)  # leave any previous filter
        keys("/", 0.4)
        for ch in name:
            keys(ch, 0.06)
        keys("\r", 1.5)

    time.sleep(1)
    type_line("# SandSmith v0.8.1: seccomp + Landlock runtime layer for Kubernetes pods", 1)
    type_line("sandsmith version", 1.5)
    type_line("kubectl version 2>/dev/null | head -2; k9s version -s | head -1", 2.5)
    type_line("# nginx 1.18.0 twice: nginx-sandsmith runs under `sandsmith run`, nginx-unprotected does not", 1)
    type_line("kubectl -n sandsmith-demo get pods", 3)
    type_line("# Open k9s. Shift-Z (plugin) injects 17 post-compromise syscalls into a pod (test hook)", 1)
    type_line("# In the logs: green = the kernel refused the call, red = the attack succeeded", 1)
    type_line("k9s -n sandsmith-demo -c pods", 6)

    # Protected pod: logs before, then attack, then logs.
    k9s_filter("nginx-sandsmith")
    keys("l", 6)                      # logs: Landlock rules, runtime layer applied at accept4
    keys("\x1b", 1.5)
    keys("Z", 3)                      # plugin: inject attack
    keys("l", 9)                      # every attack: errno=1 (EPERM)
    keys("\x1b", 1.5)

    # Unprotected pod: the same attack succeeds.
    k9s_filter("nginx-unprotected")
    keys("Z", 3)
    keys("l", 9)                      # memfd, RWX, socket, setuid, /etc/passwd succeed
    keys("\x1b", 1.5)

    # Service keeps answering.
    k9s_filter("client")
    keys("l", 7)
    keys("\x1b", 1)
    keys("\x03", 2)                   # quit k9s
    type_line("# nginx-sandsmith: every injected syscall denied, HTTP 200 throughout", 3)
    type_line("exit", 1)
    done.set()
    os.waitpid(pid, 0)


if __name__ == "__main__":
    main()
