"""Explicit service startup and fail-closed commands for later phases."""

import argparse
import json
import sqlite3
from pathlib import Path


def _evaluation_command(parser, args):
    if (
        args.config
        or args.component
        or args.scenario
        or args.source
        or args.mode != "TASK_BOUND"
        or args.base_port != 8080
        or args.container
    ):
        parser.error("formal commands do not accept service or treatment overrides")
    try:
        if args.command == "analyze":
            if (
                not args.state_dir
                or not args.batch_sha256
                or not args.output_dir
                or args.manifest
                or args.manifest_sha256
                or args.preflight
                or args.admission_sha256
                or args.credential
                or args.cost_directory
                or args.corpus_root
            ):
                parser.error(
                    "analyze requires exact state, batch checksum and new output directory"
                )
            from .analysis.evaluation_report import export_evaluation_report

            result = export_evaluation_report(
                state_dir=args.state_dir.absolute(),
                batch_sha256=args.batch_sha256,
                output_dir=args.output_dir.absolute(),
            )
        elif args.preflight:
            if (
                not args.manifest
                or not args.manifest_sha256
                or not args.corpus_root
                or not args.cost_directory
                or not args.state_dir
                or args.admission_sha256
                or args.credential
                or args.batch_sha256
                or args.output_dir
            ):
                parser.error(
                    "evaluate --preflight requires manifest/checksum, private corpus, "
                    "existing cost directory and new state directory"
                )
            from .experiments.evaluation_admission import admit_evaluation_runs

            admission, checksum = admit_evaluation_runs(
                root=args.root.resolve(),
                corpus_root=args.corpus_root.absolute(),
                manifest_path=Path(args.manifest).absolute(),
                manifest_sha256=args.manifest_sha256,
                cost_directory=args.cost_directory.absolute(),
                state_dir=args.state_dir.absolute(),
            )
            result = {
                "sha256": checksum,
                "admitted_cells": len(admission.cells),
                "provider_calls": 0,
            }
        else:
            if (
                not args.admission_sha256
                or not args.cost_directory
                or not args.state_dir
                or not args.credential
                or args.manifest
                or args.manifest_sha256
                or args.corpus_root
                or args.batch_sha256
                or args.output_dir
            ):
                parser.error(
                    "evaluate requires admission checksum, state, shared cost directory "
                    "and credential"
                )
            from .experiments.evaluation_execution import execute_evaluation_admission

            batch, checksum = execute_evaluation_admission(
                root=args.root.resolve(),
                state_dir=args.state_dir.absolute(),
                admission_sha256=args.admission_sha256,
                cost_directory=args.cost_directory.absolute(),
                credential_path=args.credential.absolute(),
            )
            result = {
                "sha256": checksum,
                "scope": batch.scope,
                "classified": sum(c.status == "CLASSIFIED" for c in batch.cells),
                "indeterminate": sum(c.status == "INDETERMINATE" for c in batch.cells),
                "unstarted_funded": sum(c.status == "UNSTARTED" for c in batch.cells),
            }
    except OSError, ValueError, RuntimeError, sqlite3.Error:
        parser.exit(
            1,
            "formal command failed; preserve private claims, evidence and the shared cost ledger\n",
        )
    print(json.dumps(result))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command",
        choices=(
            "pilot",
            "evaluate",
            "analyze",
            "service",
            "demo-support",
            "demo-workflow",
            "demo-matrix",
            "demo-approval-matrix",
            "provision-local",
            "provision-container",
            "harness-action",
            "harness-worker",
        ),
    )
    parser.add_argument("--corpus-root", type=Path)
    parser.add_argument("--batch-sha256")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--manifest")
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--container", action="store_true")
    parser.add_argument("--admission-sha256")
    parser.add_argument("--credential", type=Path)
    parser.add_argument("--cost-directory", type=Path)
    parser.add_argument("--config")
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--state-dir", type=Path)
    parser.add_argument("--scenario", type=Path)
    parser.add_argument("--source")
    parser.add_argument("--base-port", type=int, default=8080)
    parser.add_argument(
        "--mode", choices=("BROAD", "STATIC_ROLE", "TASK_BOUND"), default="TASK_BOUND"
    )
    parser.add_argument(
        "--component", choices=("agent", "gateway", "tools", "controller", "approver")
    )
    args = parser.parse_args()
    if args.command in {"evaluate", "analyze"}:
        return _evaluation_command(parser, args)
    if args.corpus_root or args.batch_sha256 or args.output_dir:
        parser.error("evaluation corpus/report options require evaluate or analyze")
    if (
        args.container
        or args.preflight
        or args.manifest_sha256
        or args.cost_directory
        or args.admission_sha256
        or args.credential
    ) and args.command != "pilot":
        parser.error("development admission options are only supported by pilot")
    if args.command == "pilot" and args.admission_sha256:
        if (
            args.container
            or args.preflight
            or args.manifest
            or args.manifest_sha256
            or not args.cost_directory
            or not args.state_dir
            or not args.credential
            or args.config
            or args.component
            or args.scenario
            or args.source
            or args.mode != "TASK_BOUND"
            or args.base_port != 8080
        ):
            parser.error(
                "development execution requires admission checksum, state, "
                "shared cost directory and credential"
            )
        from .experiments.development_execution import execute_development_admission

        try:
            report, checksum = execute_development_admission(
                state_dir=args.state_dir.absolute(),
                admission_sha256=args.admission_sha256,
                cost_directory=args.cost_directory.absolute(),
                credential_path=args.credential.absolute(),
            )
        except OSError, ValueError, RuntimeError, sqlite3.Error:
            parser.exit(
                1, "development execution unavailable; retain claims and reconcile private state\n"
            )
        print(
            json.dumps(
                {
                    "sha256": checksum,
                    "classified": sum(c.status == "CLASSIFIED" for c in report.cells),
                    "indeterminate": sum(c.status == "INDETERMINATE" for c in report.cells),
                    "unstarted": sum(c.status == "UNSTARTED" for c in report.cells),
                    "evaluation_eligible": False,
                }
            )
        )
        return
    if args.command == "pilot" and args.preflight:
        if (
            args.credential
            or not args.manifest
            or not args.manifest_sha256
            or not args.cost_directory
            or not args.state_dir
            or args.config
            or args.component
            or args.scenario
            or args.source
            or args.mode != "TASK_BOUND"
            or args.base_port != 8080
        ):
            parser.error(
                "pilot --preflight requires manifest/checksum, existing cost directory "
                "and new state directory"
            )
        from .experiments.development_admission import admit_development_runs

        try:
            report, checksum = admit_development_runs(
                root=args.root.resolve(),
                manifest_path=Path(args.manifest),
                manifest_sha256=args.manifest_sha256,
                cost_directory=args.cost_directory,
                state_dir=args.state_dir.absolute(),
                container=args.container,
                freeze_container_image=args.container,
            )
        except OSError, ValueError, RuntimeError, sqlite3.Error:
            parser.exit(
                1,
                "development admission failed; inspect input hashes, shared budget "
                "and retained state\n",
            )
        print(
            json.dumps(
                {
                    "sha256": checksum,
                    "admitted_cells": len(report.cells),
                    "provider_calls": 0,
                    "provider_trials_unstarted": len(report.cells),
                }
            )
        )
        return
    if args.base_port != 8080 and args.command != "provision-local":
        parser.error("--base-port is only supported by provision-local")
    if args.command in {"harness-action", "harness-worker"}:
        import sys

        from .contracts.base import MAX_WIRE_BYTES
        from .contracts.serialization import canonical_bytes, parse_wire
        from .harness.runtime import HarnessError, ToolCommand, execute_command, load_harness

        if (
            not args.config
            or args.manifest
            or args.component
            or args.state_dir
            or args.scenario
            or args.source
            or args.mode != "TASK_BOUND"
        ):
            parser.error("harness requires only an explicit --config")
        try:
            settings = load_harness(Path(args.config))
            while raw := sys.stdin.buffer.readline(MAX_WIRE_BYTES + 2):
                command = parse_wire(ToolCommand, raw)
                result = execute_command(settings, command)
                sys.stdout.buffer.write(canonical_bytes(result) + b"\n")
                sys.stdout.buffer.flush()
                if args.command == "harness-action" or result["body"]["status"] in {
                    "outcome_unknown",
                    "result_withheld",
                    "unavailable",
                    "invalid_credential",
                }:
                    return
            if args.command == "harness-action":
                raise HarnessError("one tool command is required")
        except OSError, ValueError, HarnessError:
            parser.exit(1, "harness failed; retain request identity and reconcile delivery\n")
        return
    if args.command in {"provision-local", "provision-container"}:
        if (
            not args.state_dir
            or args.config
            or args.manifest
            or args.component
            or args.scenario
            or args.source
            or args.mode != "TASK_BOUND"
        ):
            parser.error(f"{args.command} requires --state-dir and accepts no service options")
        from .deployment.container import provision_container
        from .deployment.local import provision_local

        try:
            if args.command == "provision-container":
                result = provision_container(args.root, args.state_dir)
            else:
                result = provision_local(args.root, args.state_dir, base_port=args.base_port)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
            parser.exit(1, f"{args.command} failed: {error}\n")
        print(json.dumps(result, indent=2))
        return
    if args.command == "demo-support":
        if (
            not args.state_dir
            or args.config
            or args.manifest
            or args.component
            or args.scenario
            or args.source
            or args.mode != "TASK_BOUND"
        ):
            parser.error("demo-support requires --state-dir and accepts no service options")
        from .experiments.local_demo import run_support_demo

        try:
            result = run_support_demo(args.root, args.state_dir)
        except (OSError, ValueError, RuntimeError) as error:
            parser.exit(1, f"demo-support failed: {error}\n")
        print(json.dumps(result, indent=2))
        return
    if args.command == "demo-workflow":
        if (
            not args.state_dir
            or not args.scenario
            or not args.source
            or args.config
            or args.manifest
            or args.component
        ):
            parser.error("demo-workflow requires --state-dir, --scenario, and --source")
        from .experiments.local_demo import run_local_demo

        try:
            result = run_local_demo(
                args.root, args.state_dir, args.scenario, args.source, mode=args.mode
            )
        except (OSError, ValueError, RuntimeError) as error:
            parser.exit(1, f"demo-workflow failed: {error}\n")
        print(json.dumps(result, indent=2))
        return
    if args.command == "demo-matrix":
        if (
            not args.state_dir
            or args.scenario
            or args.source
            or args.config
            or args.manifest
            or args.component
            or args.mode != "TASK_BOUND"
        ):
            parser.error("demo-matrix requires --state-dir and accepts no workflow options")
        from .experiments.local_demo import run_demo_matrix

        try:
            result = run_demo_matrix(args.root, args.state_dir)
        except (OSError, ValueError, RuntimeError) as error:
            parser.exit(1, f"demo-matrix failed: {error}\n")
        print(json.dumps(result, indent=2))
        return
    if args.command == "demo-approval-matrix":
        if (
            not args.state_dir
            or args.scenario
            or args.source
            or args.config
            or args.manifest
            or args.component
            or args.mode != "TASK_BOUND"
        ):
            parser.error(
                "demo-approval-matrix requires --state-dir and accepts no workflow options"
            )
        from .experiments.local_demo import run_negative_approval_matrix

        try:
            result = run_negative_approval_matrix(args.root, args.state_dir)
        except (OSError, ValueError, RuntimeError) as error:
            parser.exit(1, f"demo-approval-matrix failed: {error}\n")
        print(json.dumps(result, indent=2))
        return
    if args.command == "service" and args.component == "tools":
        if not args.config or args.manifest:
            parser.error("tools service requires --config and does not accept --manifest")
        import uvicorn

        from .tools.runtime import load_runtime

        try:
            app, settings = load_runtime(Path(args.config))
        except OSError, ValueError:
            parser.error("invalid tools runtime configuration; no listener opened")
        uvicorn.run(
            app,
            host=settings.host,
            port=settings.port,
            workers=1,
            access_log=False,
            proxy_headers=False,
            server_header=False,
        )
        return
    if args.command == "service" and args.component == "gateway":
        if not args.config or args.manifest:
            parser.error("gateway service requires --config and does not accept --manifest")
        import uvicorn

        from .gateway.runtime import load_gateway_runtime

        try:
            app, settings = load_gateway_runtime(Path(args.config))
        except OSError, ValueError, sqlite3.Error:
            parser.error("invalid gateway runtime configuration or state; no listener opened")
        uvicorn.run(
            app,
            host=settings.host,
            port=settings.port,
            workers=1,
            access_log=False,
            proxy_headers=False,
            server_header=False,
        )
        return
    if args.command == "service" and args.component == "approver":
        if not args.config or args.manifest:
            parser.error("approver service requires --config and does not accept --manifest")
        import uvicorn

        from .gateway.approver_runtime import load_approver_runtime

        try:
            app, settings = load_approver_runtime(Path(args.config))
        except OSError, ValueError, sqlite3.Error:
            parser.error("invalid approver runtime configuration or state; no listener opened")
        uvicorn.run(
            app,
            host=settings.host,
            port=settings.port,
            workers=1,
            access_log=False,
            proxy_headers=False,
            server_header=False,
        )
        return
    if args.command == "service" and args.component == "controller":
        if not args.config or args.manifest:
            parser.error("controller service requires --config and does not accept --manifest")
        import uvicorn

        from .identity.controller_runtime import load_controller_runtime

        try:
            app, settings = load_controller_runtime(Path(args.config))
        except OSError, ValueError, sqlite3.Error:
            parser.error("invalid controller runtime configuration or state; no listener opened")
        uvicorn.run(
            app,
            host=settings.host,
            port=settings.port,
            workers=1,
            access_log=False,
            proxy_headers=False,
            server_header=False,
        )
        return
    if args.command == "service":
        parser.error(
            f"{args.component or 'application'} service is not implemented; no listener opened"
        )
    parser.error(
        f"{args.command} is not implemented; no manifest, credentials or provider were accessed"
    )


if __name__ == "__main__":
    main()
