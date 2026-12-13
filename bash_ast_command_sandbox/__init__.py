"""Bash AST Command Sandbox: quote-aware shell pipeline parser & allowlist gate."""
from .core import (
    DEFAULT_READONLY_RULES,
    CommandRule,
    ParsedCommand,
    Redirection,
    SandboxDecision,
    SandboxPolicy,
    SandboxViolation,
    ShellParseError,
    ShellToken,
    evaluate_command,
    parse_shell_pipeline,
    tokenize_shell,
)

__version__ = "0.1.0"
__all__ = [
    "DEFAULT_READONLY_RULES",
    "CommandRule",
    "ParsedCommand",
    "Redirection",
    "SandboxDecision",
    "SandboxPolicy",
    "SandboxViolation",
    "ShellParseError",
    "ShellToken",
    "evaluate_command",
    "parse_shell_pipeline",
    "tokenize_shell",
]
