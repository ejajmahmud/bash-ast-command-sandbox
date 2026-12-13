"""CLI entrypoint for Bash AST Command Sandbox."""
import argparse
import json
import sys
from typing import List, Optional

from .core import CommandRule, SandboxPolicy, evaluate_command


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bash-ast-command-sandbox",
        description="Validate shell commands against AST-level allowlist policies.",
    )
    parser.add_argument("--command", required=True, help="Shell command string to evaluate")
    parser.add_argument("--policy", help="Optional JSON policy file")
    args = parser.parse_args(argv)

    try:
        policy = SandboxPolicy()
        if args.policy:
            with open(args.policy, "r", encoding="utf-8") as fh:
                pdata = json.load(fh)
            rules = {
                name: CommandRule(
                    name=name,
                    allowed_flags=tuple(spec.get("allowed_flags", ())),
                    allowed_subcommands=tuple(spec.get("allowed_subcommands", ())),
                    allow_all_flags=bool(spec.get("allow_all_flags", False)),
                    denied_flags=tuple(spec.get("denied_flags", ())),
                    max_args=spec.get("max_args"),
                )
                for name, spec in pdata.get("rules", {}).items()
            }
            policy = SandboxPolicy(
                rules=rules or policy.rules,
                allow_command_substitution=bool(pdata.get("allow_command_substitution", False)),
                allow_redirections=bool(pdata.get("allow_redirections", False)),
                allow_subshells=bool(pdata.get("allow_subshells", False)),
                allow_pipes=bool(pdata.get("allow_pipes", True)),
            )

        decision = evaluate_command(args.command, policy)
        print(json.dumps(decision.to_dict(), indent=2))
        return 0 if decision.allowed else 2
    except (OSError, TypeError, ValueError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
