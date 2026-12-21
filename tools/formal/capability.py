"""Landlock policy inclusion over declared TCP ports and lexical path rules.

Filesystem comparisons assume stable canonical absolute paths, directory rules,
and identical supported rights. The solver does not model mount topology,
symlinks, file descriptors, kernel ABI quirks, or the timing of installation.
"""
import z3

from .proof import difference


def tcp_permission(profile, direction, port):
    net = profile.get("sandsmith_landlock_net")
    if net is None or net.get(f"{direction}_any"):
        return z3.BoolVal(True)
    return z3.Or([port == p for p in net.get(direction) or []])


def within(path, dirs):
    return z3.Or([z3.Or(path == directory, z3.PrefixOf(directory + "/", path)) for directory in dirs])


def path_permission(profile, right, path):
    paths = profile.get("sandsmith_landlock_paths")
    if paths is None:
        return z3.BoolVal(True)
    write = paths.get("write") or []
    if right == "read":
        return within(path, write + (paths.get("read") or []))
    if right == "write":
        return within(path, write)
    raise ValueError(f"unknown path right {right}")


def compare_landlock(base, head):
    results = {}
    port = z3.BitVec("tcp_port", 16)
    for direction in ("bind", "connect"):
        results[f"tcp-{direction}"] = difference(tcp_permission(base, direction, port),
                                                  tcp_permission(head, direction, port),
                                                  lambda m: {"port": m.eval(port, model_completion=True).as_long()})
    path = z3.String("path")
    # A difference between two unions of directory subtrees always has a
    # witness at the root of an allowed subtree (or / for an unrestricted
    # profile). If every such root is covered, every descendant is covered.
    roots = {"/"}
    for profile in (base, head):
        paths = profile.get("sandsmith_landlock_paths") or {}
        roots.update((paths.get("read") or []) + (paths.get("write") or []))
    domain = z3.Or([path == root for root in sorted(roots)])
    for right in ("read", "write"):
        results[f"path-{right}"] = difference(path_permission(base, right, path),
                                               path_permission(head, right, path),
                                               lambda m: {"path": m.eval(path, model_completion=True).as_string()}, domain)
    return results
