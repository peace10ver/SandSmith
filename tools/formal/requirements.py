"""Workload requirements from explicit contracts, SandSmith traces and static lists."""
from dataclasses import dataclass, field
import json
import posixpath


@dataclass
class Requirement:
    kind: str
    name: str
    source: str
    evidence: str
    phase: str | None = None
    number: int | None = None
    # Each variant is a conjunction of OCI argument predicates. Variants are ORed.
    variants: list[list[dict]] = field(default_factory=lambda: [[]])
    caller: str | None = None
    jit: bool | None = None
    port: int | None = None
    path: str | None = None
    count: int | None = None
    representative_frames: list[str] = field(default_factory=list)
    recorded_errno: int | None = None


def check_phase(phase):
    if phase not in ("init", "runtime"):
        raise ValueError(f"invalid requirement phase {phase!r}")
    return phase


def check_port(port):
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError(f"invalid TCP port {port!r}")
    return port


def check_path(path):
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or posixpath.normpath(path) != path or "\x00" in path:
        raise ValueError(f"expected a canonical absolute path, got {path!r}")
    return path


def masked(index, mask, value):
    return {"index": index, "op": "SCMP_CMP_MASKED_EQ", "value": mask, "valueTwo": value & mask}


def socket_groups(trace):
    """Trace metadata stores normalized socket arguments, not full registers."""
    kinds = trace.get("runtime_sockets") or []
    if not kinds:
        kinds = [{"family": f, "type": -1, "protocol": -1} for f in trace.get("runtime_socket_families") or []]
    groups = []
    for kind in kinds:
        family, typ, protocol = kind["family"], kind["type"], kind["protocol"]
        args = [masked(0, 0xffffffff, family)]
        if typ >= 0:
            args.append(masked(1, 15, typ))
        if protocol < 0:
            groups.append([args])
            continue
        protocols = [protocol]
        default = {1: 6, 2: 17}.get(typ)
        if family in (2, 10) and default is not None and protocol in (0, default):
            protocols = [0, default]
        groups.append([args + [masked(2, 0xffffffff, p)] for p in protocols])
    return groups or [[[]]]


def from_trace(trace, ids, source):
    if trace.get("arch") != "x86_64":
        raise ValueError(f"{source}: expected x86_64 trace")
    names = {number: name for name, number in ids.items()}
    groups = {}
    frames = {}
    for event in trace["events"]:
        phase = check_phase(event["phase"])
        number = event["syscall_id"]
        if type(number) is not int or not 0 <= number < 2**30:
            raise ValueError(f"{source}: unsupported syscall number {number}")
        name = event.get("syscall_name") or names.get(number, f"syscall_{number}")
        if name in ids and ids[name] != number:
            raise ValueError(f"{source}: syscall name/number mismatch {name}/{number}")
        if name not in ids and number in names:
            name = names[number]
        count = event.get("count", 1)
        if type(count) is not int or count <= 0:
            raise ValueError(f"{source}: invalid event count {count}")
        key = (phase, number, name)
        groups[key] = groups.get(key, 0) + count
        if not frames.get(key):
            functions = [frame.get("function") for frame in event.get("frames") or []]
            frames[key] = [name for name in functions if name and name != "??"]
    if not groups:
        raise ValueError(f"{source}: trace has no syscall events")
    requirements = []
    # New opt-in scalar evidence identifies completed entries. Keep the legacy
    # attempted-call domain only for events lacking a matched exit observation.
    for observation in trace.get("scalar_observations") or []:
        phase, number, name = check_phase(observation["phase"]), observation["syscall_id"], observation["syscall_name"]
        key = (phase, number, name)
        if key not in groups:
            raise ValueError(f"{source}: scalar observation has no matching trace event {key}")
        count, success = observation["count"], observation["success"]
        if type(count) is not int or not 0 < count <= groups[key] or type(success) is not bool:
            raise ValueError(f"{source}: invalid scalar observation count/status")
        args = []
        indices = set()
        for argument in observation["arguments"]:
            index, value = argument["index"], argument["value"]
            if type(index) is not int or not 0 <= index < 6 or index in indices or type(value) is not int or not 0 <= value < 2**64:
                raise ValueError(f"{source}: invalid scalar observation argument {argument}")
            indices.add(index)
            args.append({"index": index, "op": "SCMP_CMP_EQ", "value": value})
        groups[key] -= count
        requirements.append(Requirement("syscall", name, source, "observed-success" if success else "failed-attempt",
                                        phase, number, [args], count=count, representative_frames=frames[key],
                                        recorded_errno=observation.get("errno", 0)))
    for (phase, number, name), count in sorted(groups.items()):
        if count == 0:
            continue
        # Check socket kinds separately: combining them could hide one fully blocked kind.
        variants = socket_groups(trace) if phase == "runtime" and name == "socket" else [[[]]]
        for group in variants:
            requirements.append(Requirement("syscall", name, source, "trace", phase, number,
                                            group, count=count if len(variants) == 1 else None,
                                            representative_frames=frames[(phase, number, name)]))
    net = trace.get("net_ports") or {}
    for direction in ("bind", "connect"):
        for port in sorted(set(net.get(direction) or [])):
            requirements.append(Requirement("tcp", direction, source, "trace", port=check_port(port)))
        if net.get(f"{direction}_any"):
            requirements.append(Requirement("tcp", direction, source, "trace"))
    paths = trace.get("paths") or {}
    for right in ("read", "write"):
        for path in sorted(set(paths.get(right) or [])):
            requirements.append(Requirement("path", right, source, "trace", path=check_path(path)))
    return requirements


def from_static(text, ids, source, phase="runtime"):
    phase = check_phase(phase)
    if text.lstrip().startswith("{"):
        payload = json.loads(text)
        names = payload.get("names")
        if not isinstance(names, list) or any(not isinstance(name, str) or not name for name in names):
            raise ValueError(f"{source}: expected a JSON names array")
        names = sorted(set(names))
    else:
        names = sorted({line.split("#", 1)[0].strip() for line in text.splitlines()} - {""})
    if not names:
        raise ValueError(f"{source}: static syscall list is empty")
    if set(names) - ids.keys():
        raise ValueError(f"{source}: unknown static syscalls {sorted(set(names) - ids.keys())}")
    return [Requirement("syscall", name, source, "static", phase, ids[name]) for name in names]


def from_contract(contract, ids, source):
    if set(contract) - {"syscalls", "tcp", "paths"}:
        raise ValueError(f"{source}: unsupported requirement keys")
    requirements = []
    for item in contract.get("syscalls", []):
        if set(item) - {"name", "phase", "args", "caller", "jit"}:
            raise ValueError(f"{source}: unsupported syscall requirement {item}")
        name, phase = item["name"], check_phase(item["phase"])
        if name not in ids:
            raise ValueError(f"{source}: unknown required syscall {name}")
        caller, jit = item.get("caller"), item.get("jit", False)
        if (caller is not None and (not isinstance(caller, str) or not caller)) or type(jit) is not bool:
            raise ValueError(f"{source}: invalid caller/JIT requirement {item}")
        args = item.get("args", [])
        if not isinstance(args, list):
            raise ValueError(f"{source}: expected argument predicate list")
        requirements.append(Requirement("syscall", name, source, "contract", phase, ids[name], [args], caller, jit))
    for item in contract.get("tcp", []):
        if set(item) != {"direction", "port"} or item["direction"] not in ("bind", "connect"):
            raise ValueError(f"{source}: invalid TCP requirement {item}")
        requirements.append(Requirement("tcp", item["direction"], source, "contract", port=check_port(item["port"])))
    for item in contract.get("paths", []):
        if set(item) != {"right", "path"} or item["right"] not in ("read", "write"):
            raise ValueError(f"{source}: invalid path requirement {item}")
        requirements.append(Requirement("path", item["right"], source, "contract", path=check_path(item["path"])))
    if not requirements:
        raise ValueError(f"{source}: contract is empty")
    return requirements
