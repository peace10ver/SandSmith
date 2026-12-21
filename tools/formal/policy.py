"""Policy specifications independent of the Go runtime parser and BPF generator.

OCI comparisons operate on 64-bit arguments. SandSmith runtime sockets use
Linux's 32-bit socket arguments and normalize default inet protocols.
"""
import z3

from .seccomp import ALLOW, ERRNO, X32_BIT, ENOSYS, KILL, NOTIFY, action

# Documented implicit path calls delegated to Landlock by the launcher.
LANDLOCK_PATH_CALLS = (
    "open", "openat", "creat", "mkdir", "mkdirat", "unlink", "unlinkat", "rmdir",
    "rename", "renameat", "renameat2", "truncate", "ftruncate", "chdir", "close",
    "landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self",
)


def validate_profile(profile, runtime=False):
    keys = {"defaultAction", "defaultErrnoRet", "architectures", "syscalls"}
    if runtime:
        keys |= {"sandsmith_landlock_net", "sandsmith_landlock_paths"}
    if set(profile) - keys or profile.get("defaultAction") != "SCMP_ACT_ERRNO" or profile.get("architectures") != ["SCMP_ARCH_X86_64"]:
        raise ValueError("expected an amd64 default-deny SandSmith profile")
    if runtime and profile.get("defaultErrnoRet", 1) != 1:
        raise ValueError("runtime profile must deny with EPERM")
    for rule in profile["syscalls"]:
        if rule.get("action") != "SCMP_ACT_ALLOW" or set(rule) - {"names", "action", "args", "comment"}:
            raise ValueError(f"unsupported policy rule {rule}")


def arg_condition(arg, args):
    if set(arg) - {"value", "valueTwo", "index", "op"}:
        raise ValueError(f"unsupported argument comparison {arg}")
    value, two, index = arg["value"], arg.get("valueTwo", 0), arg["index"]
    if not (0 <= index < 6 and 0 <= value < 2**64 and 0 <= two < 2**64):
        raise ValueError(f"invalid argument comparison {arg}")
    a = args[index]
    operations = {
        "SCMP_CMP_EQ": lambda: a == value,
        "SCMP_CMP_NE": lambda: a != value,
        "SCMP_CMP_LT": lambda: z3.ULT(a, value),
        "SCMP_CMP_LE": lambda: z3.ULE(a, value),
        "SCMP_CMP_GT": lambda: z3.UGT(a, value),
        "SCMP_CMP_GE": lambda: z3.UGE(a, value),
        "SCMP_CMP_MASKED_EQ": lambda: (a & value) == two,
    }
    if arg["op"] not in operations:
        raise ValueError(f"unsupported comparison {arg['op']}")
    return operations[arg["op"]]()


def outer_filter(profile, call):
    validate_profile(profile)
    allowed = []
    for rule in profile["syscalls"]:
        condition = z3.And([arg_condition(a, call.args) for a in rule.get("args") or []])
        for name in rule["names"]:
            if name not in call.ids:
                raise ValueError(f"unknown outer syscall {name}")
            allowed.append(z3.And(call.is_call(name), condition))
    foreign, x32 = z3.BitVec("outer_foreign", 32), z3.BitVec("outer_x32", 32)
    deny_errno = z3.BitVec("outer_errno", 16)
    denied = z3.BitVecVal(ERRNO, 32) | z3.ZeroExt(16, deny_errno)
    native = z3.If(z3.UGE(call.nr, X32_BIT), x32, z3.If(z3.Or(allowed), z3.BitVecVal(ALLOW, 32), denied))
    # Overapproximate the deny actions for a foreign ABI or x32 (version dependent).
    assumptions = [action(foreign) <= ERRNO, action(x32) <= ERRNO]
    return z3.If(call.native, native, foreign), assumptions


def runtime_socket_rule(args, call):
    if not 1 <= len(args) <= 3:
        raise ValueError(f"unsupported runtime socket condition {args}")
    family = args[0]
    if family["index"] != 0 or family["op"] != "SCMP_CMP_EQ" or not 0 <= family["value"] < 2**31:
        raise ValueError(f"invalid socket family {family}")
    predicates = [call.low[0] == family["value"]]
    if len(args) >= 2:
        typ = args[1]
        if typ["index"] != 1 or typ["op"] != "SCMP_CMP_MASKED_EQ" or typ["value"] != 15 or not 0 <= typ["valueTwo"] <= 15:
            raise ValueError(f"invalid socket type {typ}")
        predicates.append((call.low[1] & 15) == typ["valueTwo"])
    if len(args) == 3:
        proto = args[2]
        if proto["index"] != 2 or proto["op"] != "SCMP_CMP_EQ" or not 0 <= proto["value"] < 2**31:
            raise ValueError(f"invalid socket protocol {proto}")
        values = [proto["value"]]
        default = {1: 6, 2: 17}.get(typ["valueTwo"])
        if family["value"] in (2, 10) and default is not None and proto["value"] in (0, default):
            values = [0, default]
        predicates.append(z3.Or([call.low[2] == p for p in values]))
    return z3.And(predicates)


class RuntimePolicy:
    def __init__(self, profile, call):
        validate_profile(profile, runtime=True)
        self.call = call
        numbers, rules = set(), []
        for rule in profile["syscalls"]:
            names, args = rule["names"], rule.get("args") or []
            numbers.update(call.ids[name] for name in names)
            if args:
                if names != ["socket"]:
                    raise ValueError(f"unsupported runtime conditional rule {rule}")
                rules.append(z3.And(call.is_call("socket"), runtime_socket_rule(args, call)))
            else:
                rules.append(call.is_call(*names))
        if not numbers:
            raise ValueError("runtime allowlist is empty")
        if profile.get("sandsmith_landlock_paths") is not None:
            numbers.update(call.ids[name] for name in LANDLOCK_PATH_CALLS)
            rules.append(call.is_call(*LANDLOCK_PATH_CALLS))
        self.numbers = numbers
        self.allowed = z3.Or(rules)
        self.serving = z3.And(call.native, z3.Not(call.is_call("clone3")),
                              z3.Or(call.fionread, z3.And(self.allowed, z3.Not(call.exec_memory),
                                                       z3.Not(call.new_process), z3.Not(call.whiteout))))

    def base_result(self, notify, fork_in_kernel):
        c = self.call
        direct = z3.And(self.allowed, z3.Not(c.in_numbers(notify)), z3.Not(c.exec_memory), z3.Not(c.whiteout),
                        z3.Or(fork_in_kernel, z3.Not(c.new_process)))
        return z3.If(z3.Not(c.native), z3.BitVecVal(KILL, 32),
                     z3.If(c.is_call("clone3"), z3.BitVecVal(ENOSYS, 32),
                           z3.If(z3.Or(c.fionread, direct), z3.BitVecVal(ALLOW, 32), z3.BitVecVal(NOTIFY, 32))))


def supervisor_decision(data, call):
    """Model actual Go decide() using the parsed generator metadata."""
    kinds = data.get("sockets") or []
    family, typ, protocol = call.low[0], call.low[1] & 15, call.low[2]
    default = z3.If(typ == 1, z3.BitVecVal(6, 32), z3.If(typ == 2, z3.BitVecVal(17, 32), z3.BitVecVal(-1, 32)))
    normalized = z3.If(z3.And(z3.Or(family == 2, family == 10), z3.Or(typ == 1, typ == 2), protocol == default), z3.BitVecVal(0, 32), protocol)
    match = z3.Or([z3.And(family == k["family"],
                          z3.BoolVal(True) if k["type"] < 0 else typ == k["type"],
                          z3.BoolVal(True) if k["protocol"] < 0 else normalized == k["protocol"])
                   for k in kinds])
    bad_socket = z3.And(call.is_call("socket"), bool(kinds), z3.Not(match))
    allows = z3.And(call.in_numbers(data["allowlist"]), z3.Not(call.exec_memory),
                    z3.Not(call.new_process), z3.Not(call.whiteout), z3.Not(bad_socket))
    return allows, z3.And(z3.Not(call.exec_memory), z3.Not(allows))
