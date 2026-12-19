#!/usr/bin/env python3
"""SandSmith Unified CLI Entrypoint.

Subcommands:
  - record  : Trace a target ELF binary via eBPF/BCC (init vs. runtime phases).
  - explain : Symbolize user stacks (addr2line / dynsym) and generate Markdown report.
  - verify  : Export Docker JSON + libseccomp C policies and run automated attack probes.
  - all     : Run the full record -> explain -> verify pipeline end-to-end.
"""

import argparse
import os
import sys
from pathlib import Path
from typing import List, Optional

SRC_DIR = Path(__file__).resolve().parent
REPO_ROOT = SRC_DIR.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

DEFAULT_SCHEMA_PATH = REPO_ROOT / "schemas" / "trace_profile.schema.json"


def _cmd_record(args: argparse.Namespace) -> int:
    from recorder.collector import run_recorder

    run_recorder(
        target_path=args.target,
        output_path=args.output,
        duration=args.duration,
        transition_func=args.transition_func,
        schema_path=args.schema,
    )
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    from explainer.report_gen import generate_report
    from explainer.symbolizer import symbolize_trace

    symbolize_trace(
        input_path=args.input,
        output_path=args.explained_output,
    )
    generate_report(
        input_path=args.explained_output,
        output_path=args.report_output,
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    from verifier.exporter import export_policies
    from verifier.runner import run_verification

    export_policies(
        input_path=args.input,
        docker_output=args.docker_output,
        libseccomp_output=args.c_output,
        phase=args.phase,
    )
    passed = run_verification(
        policy_path=args.c_output,
        profile_path=args.docker_output,
        probes_dir=args.probes_dir,
        build_dir=args.build_dir,
        skip_normal_check=args.skip_normal_check,
    )
    return 0 if passed else 1


def _cmd_all(args: argparse.Namespace) -> int:
    from explainer.report_gen import generate_report
    from explainer.symbolizer import symbolize_trace
    from recorder.collector import run_recorder
    from verifier.exporter import export_policies
    from verifier.runner import run_verification

    out_dir = os.path.abspath(args.output_dir)
    os.makedirs(out_dir, exist_ok=True)

    raw_trace = os.path.join(out_dir, "raw_trace.json")
    explained_trace = os.path.join(out_dir, "explained_trace.json")
    explain_report = os.path.join(out_dir, "explain_report.md")
    docker_profile = os.path.join(out_dir, "seccomp_profile.json")
    libseccomp_c = os.path.join(out_dir, "seccomp_policy.c")
    build_dir = os.path.join(out_dir, "verify_bin")

    print("\n================ [Stage 1/3] RECORD ================")
    run_recorder(
        target_path=args.target,
        output_path=raw_trace,
        duration=args.duration,
        transition_func=args.transition_func,
        schema_path=args.schema,
    )

    print("\n================ [Stage 2/3] EXPLAIN ================")
    symbolize_trace(
        input_path=raw_trace,
        output_path=explained_trace,
    )
    generate_report(
        input_path=explained_trace,
        output_path=explain_report,
    )

    print("\n================ [Stage 3/3] VERIFY =================")
    export_policies(
        input_path=explained_trace,
        docker_output=docker_profile,
        libseccomp_output=libseccomp_c,
        phase=args.phase,
    )
    passed = run_verification(
        policy_path=libseccomp_c,
        profile_path=docker_profile,
        probes_dir=args.probes_dir,
        build_dir=build_dir,
        skip_normal_check=args.skip_normal_check,
    )
    return 0 if passed else 1


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sandsmith",
        description="SandSmith: Explainable & Verifiable Seccomp Sandbox Generator.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # record
    p_rec = subparsers.add_parser(
        "record",
        help="Trace target binary syscalls via eBPF/BCC (split into init and runtime).",
    )
    p_rec.add_argument("--target", required=True, help="Path to target ELF binary.")
    p_rec.add_argument(
        "--duration",
        type=float,
        default=5.0,
        help="Maximum tracing duration in seconds (default: 5.0).",
    )
    p_rec.add_argument(
        "--output",
        default="output/raw_trace.json",
        help="Output raw trace JSON path (default: output/raw_trace.json).",
    )
    p_rec.add_argument(
        "--transition-func",
        default="enter_runtime_phase",
        help="Uprobe symbol separating init and runtime phases (default: enter_runtime_phase).",
    )
    p_rec.add_argument(
        "--schema",
        type=Path,
        default=DEFAULT_SCHEMA_PATH,
        help=f"JSON schema path for trace validation (default: {DEFAULT_SCHEMA_PATH}).",
    )
    p_rec.set_defaults(func=_cmd_record)

    # explain
    p_exp = subparsers.add_parser(
        "explain",
        help="Symbolize recorded user stacks and generate explainability report.",
    )
    p_exp.add_argument(
        "--input",
        default="output/raw_trace.json",
        help="Input raw trace JSON path (default: output/raw_trace.json).",
    )
    p_exp.add_argument(
        "--explained-output",
        default="output/explained_trace.json",
        help="Output symbolized trace JSON path (default: output/explained_trace.json).",
    )
    p_exp.add_argument(
        "--report-output",
        default="output/explain_report.md",
        help="Output Markdown report path (default: output/explain_report.md).",
    )
    p_exp.set_defaults(func=_cmd_explain)

    # verify
    p_ver = subparsers.add_parser(
        "verify",
        help="Export Docker JSON + libseccomp C policies and execute attack probes.",
    )
    p_ver.add_argument(
        "--input",
        default="output/explained_trace.json",
        help="Input explained trace JSON path (default: output/explained_trace.json).",
    )
    p_ver.add_argument(
        "--docker-output",
        default="output/seccomp_profile.json",
        help="Output Docker seccomp profile JSON path (default: output/seccomp_profile.json).",
    )
    p_ver.add_argument(
        "--c-output",
        default="output/seccomp_policy.c",
        help="Output libseccomp C policy path (default: output/seccomp_policy.c).",
    )
    p_ver.add_argument(
        "--phase",
        choices=["runtime", "init", "all"],
        default="runtime",
        help="Traced phase to export into the seccomp allowlist (default: runtime).",
    )
    p_ver.add_argument(
        "--probes-dir",
        default="probes",
        help="Directory containing probe_*.c files (default: probes).",
    )
    p_ver.add_argument(
        "--build-dir",
        default="output/verify_bin",
        help="Directory for compiled verification binaries (default: output/verify_bin).",
    )
    p_ver.add_argument(
        "--skip-normal-check",
        action="store_true",
        help="Skip the benign runtime heartbeat check.",
    )
    p_ver.set_defaults(func=_cmd_verify)

    # all
    p_all = subparsers.add_parser(
        "all",
        help="Run the complete record -> explain -> verify pipeline end-to-end.",
    )
    p_all.add_argument("--target", required=True, help="Path to target ELF binary.")
    p_all.add_argument(
        "--duration",
        type=float,
        default=5.0,
        help="Maximum tracing duration in seconds (default: 5.0).",
    )
    p_all.add_argument(
        "--transition-func",
        default="enter_runtime_phase",
        help="Uprobe symbol separating init and runtime phases (default: enter_runtime_phase).",
    )
    p_all.add_argument(
        "--output-dir",
        default="output",
        help="Directory for all generated pipeline artifacts (default: output).",
    )
    p_all.add_argument(
        "--phase",
        choices=["runtime", "init", "all"],
        default="runtime",
        help="Traced phase to export into the seccomp allowlist (default: runtime).",
    )
    p_all.add_argument(
        "--probes-dir",
        default="probes",
        help="Directory containing probe_*.c files (default: probes).",
    )
    p_all.add_argument(
        "--schema",
        type=Path,
        default=DEFAULT_SCHEMA_PATH,
        help=f"JSON schema path for trace validation (default: {DEFAULT_SCHEMA_PATH}).",
    )
    p_all.add_argument(
        "--skip-normal-check",
        action="store_true",
        help="Skip the benign runtime heartbeat check.",
    )
    p_all.set_defaults(func=_cmd_all)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"[!] Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
