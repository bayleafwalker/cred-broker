from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import broker_from_json
from .execution import execute_with_lease
from .git_helper import serve_get
from .models import (
    AuthenticatedContext,
    Capability,
    CapabilityRequest,
    DecisionOutcome,
    Delivery,
)


def _add_context_arguments(command: argparse.ArgumentParser) -> None:
    command.add_argument("--test-context", action="store_true", required=True)
    command.add_argument("--subject", required=True)
    command.add_argument("--session", required=True)
    command.add_argument("--host", required=True)
    command.add_argument("--interactive", action="store_true")
    command.add_argument("--supervised", action="store_true")
    command.add_argument("--step-up", action="store_true")


def _add_target_arguments(command: argparse.ArgumentParser) -> None:
    target = command.add_mutually_exclusive_group(required=True)
    target.add_argument("--repository")
    target.add_argument("--cwd")
    command.add_argument("--project")
    command.add_argument("--requested-ttl-seconds", type=int)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="credctl")
    root.add_argument("--config", required=True, type=Path)
    commands = root.add_subparsers(dest="command", required=True)

    explain = commands.add_parser("explain", help="evaluate a capability without minting")
    explain.add_argument("capability", type=Capability)
    _add_target_arguments(explain)
    _add_context_arguments(explain)

    execute = commands.add_parser("exec", help="run one child process with a vended credential")
    execute.add_argument("capability", type=Capability)
    _add_target_arguments(execute)
    _add_context_arguments(execute)

    helper = commands.add_parser("git-helper", help="implement Git's credential-helper protocol")
    helper.add_argument("operation", choices=["get", "store", "erase"])
    helper.add_argument("--capability", type=Capability, default=Capability.REPO_WRITE)
    _add_context_arguments(helper)
    return root


def main(argv: list[str] | None = None) -> int:
    arguments = list(argv) if argv is not None else sys.argv[1:]
    child_command: list[str] = []
    if "exec" in arguments:
        try:
            delimiter = arguments.index("--")
        except ValueError:
            raise SystemExit("credctl exec requires -- before the child command") from None
        child_command = arguments[delimiter + 1 :]
        arguments = arguments[:delimiter]
    args = parser().parse_args(arguments)
    # This explicit switch keeps caller-asserted identity confined to a local
    # harness. Production handlers must construct context after authentication.
    if not args.test_context:
        raise SystemExit("identity flags require --test-context")
    context = AuthenticatedContext(
        subject_id=args.subject,
        session_id=args.session,
        host_id=args.host,
        authenticated=True,
        interactive=args.interactive,
        supervised=args.supervised,
        step_up=args.step_up,
    )
    broker = broker_from_json(args.config)

    if args.command == "git-helper":
        if args.operation != "get":
            return 0
        return serve_get(broker=broker, context=context, capability=args.capability)

    request = CapabilityRequest(
        capability=args.capability,
        repository=args.repository,
        project=args.project,
        cwd=args.cwd,
        requested_ttl_seconds=args.requested_ttl_seconds,
    )
    decision = broker.authorize(context, request)
    if args.command == "explain":
        print(json.dumps(decision.to_dict(), indent=2, sort_keys=True))
        return 0 if decision.outcome is DecisionOutcome.ALLOW else 3
    if decision.outcome is not DecisionOutcome.ALLOW or decision.delivery is not Delivery.VEND:
        print(json.dumps(decision.to_dict(), indent=2, sort_keys=True))
        return 3
    if not child_command:
        raise SystemExit("credctl exec requires a command after --")
    lease = broker.issue(context, decision.decision_id)
    return execute_with_lease(lease, child_command)


if __name__ == "__main__":
    raise SystemExit(main())
