"""Pure-Python shell tokenizer, pipeline AST parser, and policy evaluator."""
import os
import posixpath
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple


SHELL_INTERPRETERS = frozenset(
    {"sh", "bash", "zsh", "dash", "ksh", "ash", "python", "python3", "perl", "ruby", "node", "eval", "exec"}
)
DOWNLOAD_TOOLS = frozenset({"curl", "wget", "fetch", "nc", "ncat", "socat"})
DEFAULT_SECRET_PATTERNS: Tuple[str, ...] = (
    ".env",
    ".ssh",
    "id_rsa",
    "id_ed25519",
    ".aws/credentials",
    ".netrc",
    "/etc/shadow",
    "/etc/passwd",
    "/proc/self/environ",
)


class ShellParseError(ValueError):
    """Raised when shell syntax is malformed (e.g., unclosed quotes)."""


@dataclass(frozen=True)
class ShellToken:
    """Single shell lexical token."""

    kind: str  # WORD, OP, REDIR
    value: str
    has_substitution: bool = False
    substitutions: Tuple[str, ...] = ()


@dataclass(frozen=True)
class Redirection:
    """Parsed I/O redirection attached to a command."""

    operator: str
    target: str


@dataclass(frozen=True)
class ParsedCommand:
    """Single command node inside a shell pipeline or list."""

    executable: str
    args: Tuple[str, ...]
    env_assignments: Tuple[str, ...] = ()
    redirections: Tuple[Redirection, ...] = ()
    preceding_operator: Optional[str] = None
    substitutions: Tuple[str, ...] = ()


@dataclass(frozen=True)
class CommandRule:
    """Allowlist specification for an approved executable."""

    name: str
    allowed_flags: Tuple[str, ...] = ()
    allowed_subcommands: Tuple[str, ...] = ()
    allow_all_flags: bool = False
    denied_flags: Tuple[str, ...] = ()
    max_args: Optional[int] = None


DEFAULT_READONLY_RULES: Dict[str, CommandRule] = {
    "ls": CommandRule("ls", allowed_flags=("-l", "-a", "-la", "-al", "-h", "-1")),
    "pwd": CommandRule("pwd", max_args=0),
    "echo": CommandRule("echo", allow_all_flags=True),
    "grep": CommandRule("grep", allowed_flags=("-n", "-r", "-i", "-E", "-l", "-c")),
    "rg": CommandRule("rg", allowed_flags=("-n", "-i", "-l", "-g", "--json")),
    "git": CommandRule(
        "git",
        allowed_subcommands=("status", "diff", "log", "show", "branch"),
        allowed_flags=("--oneline", "--stat", "-n", "--cached", "--name-only"),
    ),
    "pytest": CommandRule("pytest", allowed_flags=("-q", "-v", "-k", "-x", "--tb=short")),
}


@dataclass(frozen=True)
class SandboxPolicy:
    """Policy controlling shell operators, substitutions, and command rules."""

    rules: Dict[str, CommandRule] = field(default_factory=lambda: dict(DEFAULT_READONLY_RULES))
    allow_command_substitution: bool = False
    allow_redirections: bool = False
    allow_subshells: bool = False
    allow_pipes: bool = True
    secret_patterns: Tuple[str, ...] = DEFAULT_SECRET_PATTERNS


@dataclass(frozen=True)
class SandboxViolation:
    """Single security violation discovered in shell AST."""

    code: str
    message: str
    command: str

    def to_dict(self) -> Dict[str, str]:
        return {"code": self.code, "message": self.message, "command": self.command}


@dataclass(frozen=True)
class SandboxDecision:
    """Evaluation verdict for a shell command string."""

    allowed: bool
    commands: Tuple[ParsedCommand, ...]
    violations: Tuple[SandboxViolation, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "allowed": self.allowed,
            "command_count": len(self.commands),
            "commands": [
                {
                    "executable": c.executable,
                    "args": list(c.args),
                    "preceding_operator": c.preceding_operator,
                }
                for c in self.commands
            ],
            "violations": [v.to_dict() for v in self.violations],
        }


def _extract_balanced_paren(text: str, start: int) -> Tuple[str, int]:
    depth = 1
    i = start
    n = len(text)
    in_single = False
    in_double = False
    while i < n:
        ch = text[i]
        if ch == "\\" and not in_single and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[start:i], i + 1
        i += 1
    raise ShellParseError("Unclosed $(...) command substitution")


def tokenize_shell(command: str) -> List[ShellToken]:
    """Tokenize a shell command string preserving quotes, operators, and substitutions."""
    tokens: List[ShellToken] = []
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if ch.isspace():
            i += 1
            continue

        # Comments
        if ch == "#":
            while i < n and command[i] != "\n":
                i += 1
            continue

        # Multi-char operators & redirections
        two = command[i : i + 2]
        if two in {"&&", "||", ">>", "2>", "&>"}:
            kind = "REDIR" if two in {">>", "2>", "&>"} else "OP"
            tokens.append(ShellToken(kind, two))
            i += 2
            continue

        if ch in {"|", ";", "&", "(", ")"}:
            tokens.append(ShellToken("OP", ch))
            i += 1
            continue

        if ch in {">", "<"}:
            tokens.append(ShellToken("REDIR", ch))
            i += 1
            continue

        # Word token (may combine single/double quotes and substitutions)
        buf: List[str] = []
        subs: List[str] = []
        while i < n and not command[i].isspace() and command[i] not in {"|", ";", "&", ">", "<", "(", ")"}:
            c = command[i]
            if c == "'":
                i += 1
                start = i
                while i < n and command[i] != "'":
                    i += 1
                if i >= n:
                    raise ShellParseError("Unclosed single quote")
                buf.append(command[start:i])
                i += 1
            elif c == '"':
                i += 1
                while i < n and command[i] != '"':
                    if command[i] == "\\" and i + 1 < n:
                        buf.append(command[i + 1])
                        i += 2
                    elif command[i : i + 2] == "$(":
                        sub_src, next_i = _extract_balanced_paren(command, i + 2)
                        subs.append(sub_src)
                        buf.append(f"$({sub_src})")
                        i = next_i
                    elif command[i] == "`":
                        i += 1
                        b_start = i
                        while i < n and command[i] != "`":
                            i += 1
                        if i >= n:
                            raise ShellParseError("Unclosed backtick in double quotes")
                        sub_src = command[b_start:i]
                        subs.append(sub_src)
                        buf.append(f"`{sub_src}`")
                        i += 1
                    else:
                        buf.append(command[i])
                        i += 1
                if i >= n:
                    raise ShellParseError("Unclosed double quote")
                i += 1
            elif c == "\\" and i + 1 < n:
                buf.append(command[i + 1])
                i += 2
            elif command[i : i + 2] == "$(":
                sub_src, next_i = _extract_balanced_paren(command, i + 2)
                subs.append(sub_src)
                buf.append(f"$({sub_src})")
                i = next_i
            elif c == "`":
                i += 1
                b_start = i
                while i < n and command[i] != "`":
                    i += 1
                if i >= n:
                    raise ShellParseError("Unclosed backtick")
                sub_src = command[b_start:i]
                subs.append(sub_src)
                buf.append(f"`{sub_src}`")
                i += 1
            else:
                buf.append(c)
                i += 1

        tokens.append(
            ShellToken(
                "WORD",
                "".join(buf),
                has_substitution=bool(subs),
                substitutions=tuple(subs),
            )
        )
    return tokens


def _is_env_assignment(word: str) -> bool:
    if "=" not in word or word.startswith("="):
        return False
    name, _ = word.split("=", 1)
    return name.replace("_", "").isalnum() and not name[0].isdigit()


def parse_shell_pipeline(command: str) -> Tuple[List[ParsedCommand], List[str]]:
    """Parse tokenized shell command into ParsedCommand list and subshell markers."""
    tokens = tokenize_shell(command)
    commands: List[ParsedCommand] = []
    subshell_ops: List[str] = []

    current_words: List[ShellToken] = []
    current_redirs: List[Redirection] = []
    preceding_op: Optional[str] = None

    def flush() -> None:
        if not current_words and not current_redirs:
            return
        envs: List[str] = []
        idx = 0
        while idx < len(current_words) and _is_env_assignment(current_words[idx].value):
            envs.append(current_words[idx].value)
            idx += 1
        if idx >= len(current_words):
            raise ShellParseError("Command missing executable after env assignment/redirection")
        exe_tok = current_words[idx]
        arg_toks = current_words[idx + 1 :]
        subs: List[str] = list(exe_tok.substitutions)
        for tok in arg_toks:
            subs.extend(tok.substitutions)
        commands.append(
            ParsedCommand(
                executable=exe_tok.value,
                args=tuple(t.value for t in arg_toks),
                env_assignments=tuple(envs),
                redirections=tuple(current_redirs),
                preceding_operator=preceding_op,
                substitutions=tuple(subs),
            )
        )
        current_words.clear()
        current_redirs.clear()

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.kind == "OP":
            if tok.value in {"(", ")"}:
                subshell_ops.append(tok.value)
                i += 1
                continue
            flush()
            preceding_op = tok.value
            i += 1
        elif tok.kind == "REDIR":
            if i + 1 >= len(tokens) or tokens[i + 1].kind != "WORD":
                raise ShellParseError(f"Redirection '{tok.value}' missing target")
            current_redirs.append(Redirection(tok.value, tokens[i + 1].value))
            i += 2
        else:
            current_words.append(tok)
            i += 1
    flush()
    return commands, subshell_ops


def _matches_secret(arg: str, patterns: Sequence[str]) -> Optional[str]:
    norm = arg.replace("\\", "/").lower()
    base = posixpath.basename(norm)
    for pat in patterns:
        p = pat.lower()
        if base == p or norm == p or norm.endswith("/" + p) or p in norm:
            return pat
    return None


def evaluate_command(
    command: str, policy: Optional[SandboxPolicy] = None
) -> SandboxDecision:
    """Validate a shell command string against SandboxPolicy."""
    active = policy or SandboxPolicy()
    if not command or not command.strip():
        return SandboxDecision(
            allowed=False,
            commands=(),
            violations=(SandboxViolation("EMPTY_COMMAND", "Command string is empty", ""),),
        )
    try:
        parsed, subshell_ops = parse_shell_pipeline(command)
    except ShellParseError as exc:
        return SandboxDecision(
            allowed=False,
            commands=(),
            violations=(SandboxViolation("PARSE_ERROR", str(exc), command),),
        )

    violations: List[SandboxViolation] = []
    if subshell_ops and not active.allow_subshells:
        violations.append(
            SandboxViolation("SUBSHELL_DENIED", "Subshell '(...)' syntax is disallowed", command)
        )

    for idx, cmd in enumerate(parsed):
        exe_base = os.path.basename(cmd.executable)

        if cmd.preceding_operator == "|" and not active.allow_pipes:
            violations.append(
                SandboxViolation("PIPE_DENIED", "Pipes '|' are disabled by policy", cmd.executable)
            )

        # Detect curl/wget piped into shell interpreter
        if idx > 0 and cmd.preceding_operator == "|":
            prev_exe = os.path.basename(parsed[idx - 1].executable)
            if prev_exe in DOWNLOAD_TOOLS and exe_base in SHELL_INTERPRETERS:
                violations.append(
                    SandboxViolation(
                        "PIPE_TO_SHELL_BLOCKED",
                        f"Remote download '{prev_exe}' piped into '{exe_base}' is forbidden",
                        f"{prev_exe} | {exe_base}",
                    )
                )

        if cmd.substitutions and not active.allow_command_substitution:
            violations.append(
                SandboxViolation(
                    "CMD_SUBSTITUTION_DENIED",
                    "Command substitution $() or backticks are disallowed",
                    cmd.executable,
                )
            )

        if cmd.redirections:
            for redir in cmd.redirections:
                if "/dev/tcp/" in redir.target or "/dev/udp/" in redir.target:
                    violations.append(
                        SandboxViolation(
                            "DEV_NET_REDIR",
                            "Network device redirection is forbidden",
                            redir.target,
                        )
                    )
                if not active.allow_redirections:
                    violations.append(
                        SandboxViolation(
                            "REDIRECTION_DENIED",
                            f"Shell redirection '{redir.operator}' is disallowed",
                            redir.target,
                        )
                    )

        for arg in cmd.args:
            matched = _matches_secret(arg, active.secret_patterns)
            if matched:
                violations.append(
                    SandboxViolation(
                        "SECRET_PATH_ACCESS",
                        f"Argument accesses protected secret pattern '{matched}'",
                        arg,
                    )
                )

        rule = active.rules.get(exe_base) or active.rules.get(cmd.executable)
        if rule is None:
            violations.append(
                SandboxViolation(
                    "COMMAND_NOT_ALLOWED",
                    f"Command '{cmd.executable}' is not in allowlist",
                    cmd.executable,
                )
            )
            continue

        if rule.max_args is not None and len(cmd.args) > rule.max_args:
            violations.append(
                SandboxViolation(
                    "TOO_MANY_ARGS",
                    f"'{exe_base}' allows at most {rule.max_args} args",
                    cmd.executable,
                )
            )

        positional: List[str] = []
        for arg in cmd.args:
            if arg.startswith("-") and arg != "-":
                flag_name = arg.split("=", 1)[0]
                if flag_name in rule.denied_flags or arg in rule.denied_flags:
                    violations.append(
                        SandboxViolation(
                            "DENIED_FLAG",
                            f"Flag '{arg}' is explicitly denied for '{exe_base}'",
                            cmd.executable,
                        )
                    )
                elif not rule.allow_all_flags and (
                    arg not in rule.allowed_flags and flag_name not in rule.allowed_flags
                ):
                    violations.append(
                        SandboxViolation(
                            "FLAG_NOT_ALLOWED",
                            f"Flag '{arg}' is not allowlisted for '{exe_base}'",
                            cmd.executable,
                        )
                    )
            else:
                positional.append(arg)

        if rule.allowed_subcommands:
            if not positional or positional[0] not in rule.allowed_subcommands:
                sub = positional[0] if positional else "<none>"
                violations.append(
                    SandboxViolation(
                        "SUBCOMMAND_NOT_ALLOWED",
                        f"Subcommand '{sub}' not allowed for '{exe_base}'",
                        cmd.executable,
                    )
                )

    return SandboxDecision(
        allowed=len(violations) == 0,
        commands=tuple(parsed),
        violations=tuple(violations),
    )
