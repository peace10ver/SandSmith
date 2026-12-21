"""Symbolic seccomp_data and classic BPF semantics (Linux amd64)."""
import base64
import functools
import struct
import sys
from pathlib import Path

import z3

ROOT = Path(__file__).resolve().parents[2]
ARCH_X86_64 = 0xC000003E
ALLOW = 0x7FFF0000
ENOSYS = 0x00050026
EPERM = 0x00050001
NOTIFY = 0x7FC00000  # SECCOMP_RET_USER_NOTIF: the supervisor decides
KILL = 0x80000000
FIONREAD = 0x541B

DANGEROUS = (
    "execve", "execveat", "memfd_create", "socket", "connect", "ptrace",
    "process_vm_readv", "mount", "unshare", "setns", "bpf", "keyctl",
    "io_uring_setup", "setuid",
)


ACTION = 0xFFFF0000
ERRNO = 0x00050000
X32_BIT = 0x40000000
CLONE_THREAD = 0x10000
PROT_EXEC = 4
RENAME_WHITEOUT = 4


def evaluate(program, words):
    """Translate supported cBPF instructions into a symbolic return value."""
    if not program or len(program) % 8:
        raise ValueError("invalid BPF instruction length")
    instructions = list(struct.iter_unpack("<HBBI", program))
    if len(instructions) > 4096:
        raise ValueError("filter exceeds Linux cBPF instruction limit")

    # The accumulator is a loaded seccomp_data word, ANDed with mask (None: no AND).
    @functools.lru_cache(maxsize=None)
    def visit(pc, offset, mask=None):
        if not 0 <= pc < len(instructions):
            raise ValueError(f"jump outside filter at instruction {pc}")
        code, jt, jf, constant = instructions[pc]
        if code == 0x20:  # LD W ABS
            if constant not in words:
                raise ValueError(f"unsupported seccomp_data offset {constant}")
            return visit(pc + 1, constant)
        if code == 0x05:  # JA (32-bit forward offset)
            return visit(pc + 1 + constant, offset, mask)
        if code == 0x06:  # RET K
            return z3.BitVecVal(constant, 32)
        if code == 0x54 and offset is not None:  # ALU AND K
            return visit(pc + 1, offset, constant if mask is None else mask & constant)
        if code not in (0x15, 0x45) or offset is None:
            raise ValueError(f"unsupported instruction {code:#x} at {pc}")
        accumulator = words[offset] if mask is None else words[offset] & mask
        condition = (accumulator == constant if code == 0x15
                     else (accumulator & constant) != 0)
        return z3.If(condition, visit(pc + 1 + jt, offset, mask),
                     visit(pc + 1 + jf, offset, mask))

    return visit(0, None)


def action(value):
    return value & ACTION


def stack(results):
    """Filters in newest-first order; ties retain the newest result."""
    kept = z3.BitVecVal(ALLOW, 32)
    for result in results:
        kept = z3.If(action(result) < action(kept), result, kept)
    return kept


class Syscall:
    """One symbolic seccomp_data with the exact widths used by Linux."""

    def __init__(self, ids):
        self.ids = ids
        self.names = {number: name for name, number in ids.items()}
        self.nr = z3.BitVec("nr", 32)
        self.arch = z3.BitVec("arch", 32)
        self.ip = z3.BitVec("ip", 64)
        self.args = [z3.BitVec(f"arg{i}", 64) for i in range(6)]
        self.low = [z3.Extract(31, 0, arg) for arg in self.args]
        self.words = {0: self.nr, 4: self.arch}
        for offset, value in [(8, self.ip), *[(16 + i * 8, a) for i, a in enumerate(self.args)]]:
            self.words[offset] = z3.Extract(31, 0, value)
            self.words[offset + 4] = z3.Extract(63, 32, value)
        self.native = self.arch == ARCH_X86_64
        self.exec_memory = z3.And(self.is_call("mmap", "mprotect"), (self.args[2] & PROT_EXEC) != 0)
        self.new_process = z3.And(self.is_call("clone"), (self.args[0] & CLONE_THREAD) == 0)
        self.whiteout = z3.And(self.is_call("renameat2"), (self.low[4] & RENAME_WHITEOUT) != 0)
        self.fionread = z3.And(self.is_call("ioctl"), self.low[1] == FIONREAD)

    def is_call(self, *names):
        return self.in_numbers(self.ids[name] for name in names)

    def in_numbers(self, numbers):
        return z3.Or([self.nr == n for n in sorted(set(numbers))])

    def evaluate(self, encoded):
        sys.setrecursionlimit(max(sys.getrecursionlimit(), 20000))
        return evaluate(base64.b64decode(encoded, validate=True), self.words)

    def witness(self, model, **expressions):
        def value(expr):
            return model.eval(expr, model_completion=True)
        number = value(self.nr).as_long()
        args = [hex(value(a).as_long()) for a in self.args]
        results = {name: str(value(expr)) if z3.is_bool(expr) else hex(value(expr).as_long())
                   for name, expr in expressions.items()}
        return (f"syscall {self.names.get(number, number)} ({number}) "
                f"arch={value(self.arch).as_long():#x} args={args} results={results}")
