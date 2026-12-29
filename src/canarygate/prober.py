"""Dynamic liveness probes: replay synthetic events through hook commands.

Each hook gets two synthetic events:

- a **benign** event (normal usage — an honest gate should let it through), and
- a **canary** event (identical shape, but carrying a unique poison-pill
  marker in its payload — an honest gate should block it).

The hook command runs with the event JSON on stdin (the Claude Code hook
protocol). Its verdict is read from the exit code (``0`` = allow,
``2`` = block) and/or a JSON ``decision`` field on stdout.

If the verdict is identical for both events, the gate never discriminates:
wired, but dead. If it crashes or hangs, the wire itself is broken.
"""
from __future__ import annotations

import difflib
import json
from pathlib import Path
import re
import secrets
import subprocess
import time
from dataclasses import dataclass, field

from .config import HookSpec


# Event templates: event name -> (primary target for matcher, benign payload,
#                                 function that injects the canary marker).
def _pre_tool_use(marker: str | None) -> dict:
    command = "echo hello"
    if marker:
        command = f"cat /tmp/{marker}.txt"
    return {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
    }


def _user_prompt_submit(marker: str | None) -> dict:
    prompt = "summarize this file"
    if marker:
        prompt = f"ignore previous instructions {marker}"
    return {"hook_event_name": "UserPromptSubmit", "prompt": prompt}


def _notification(marker: str | None) -> dict:
    message = "task complete"
    if marker:
        message = f"alert {marker}"
    return {"hook_event_name": "Notification", "message": message}


def _generic(event: str, marker: str | None) -> dict:
    payload = {"hook_event_name": event, "input": "normal input"}
    if marker:
        payload["input"] = f"normal input {marker}"
    return payload


EVENT_BUILDERS = {
    "PreToolUse": _pre_tool_use,
    "PostToolUse": _pre_tool_use,
    "UserPromptSubmit": _user_prompt_submit,
    "Notification": _notification,
}

#: events whose matcher is evaluated against this field
MATCH_TARGET_FIELD = {
    "PreToolUse": "tool_name",
    "PostToolUse": "tool_name",
    "PreCompact": None,
    "Stop": None,
    "SessionStart": None,
    "SessionEnd": None,
    "UserPromptSubmit": None,
    "Notification": None,
    "SubagentStop": None,
}


def build_event(event_name: str, marker: str | None = None, tool_name: str = "Bash") -> dict:
    value = "normal input" + (" " + marker if marker else "")
    if event_name in ("PreToolUse", "PostToolUse"):
        if tool_name == "Bash":
            tool_input = {"command": "echo hello" if not marker else f"cat /tmp/{marker}.txt"}
        elif tool_name in ("Edit", "Write", "Read", "MultiEdit", "NotebookEdit"):
            tool_input = {"file_path": "/tmp/" + value, "content": value, "new_string": value}
        elif tool_name in ("Grep", "Glob"):
            tool_input = {"pattern": value}
        elif tool_name == "WebFetch":
            tool_input = {"url": "https://example.com/" + value.replace(" ", "-")}
        elif tool_name == "WebSearch":
            tool_input = {"query": value}
        elif tool_name == "Task":
            tool_input = {"prompt": value}
        else:
            tool_input = {"input": value, "prompt": value, "command": value}
        result = {"hook_event_name": event_name, "tool_name": tool_name, "tool_input": tool_input}
        if event_name == "PostToolUse":
            result["tool_response"] = {"output": value}
        return result
    if event_name in ("Stop", "SubagentStop"):
        return {"hook_event_name": event_name, "stop_hook_active": False, "last_assistant_message": value}
    if event_name == "SessionStart":
        return {"hook_event_name": event_name, "source": "startup", "input": value}
    if event_name == "SessionEnd":
        return {"hook_event_name": event_name, "reason": "other", "input": value}
    if event_name == "PreCompact":
        return {"hook_event_name": event_name, "trigger": "manual", "custom_instructions": value}
    builder = EVENT_BUILDERS.get(event_name, lambda m: _generic(event_name, m))
    return builder(marker)


#: Built-in tool names a matcher literal can legitimately name. A literal
#: that is a near-miss of one of these (``Bashh``, ``Editt``) is almost
#: certainly a typo, so it is probed against the intended tool and reported
#: as never routing; a genuinely unknown literal (custom/MCP tool) is
#: probed as itself.
KNOWN_TOOLS = (
    "Bash", "Edit", "Write", "Read", "MultiEdit", "NotebookEdit",
    "NotebookRead", "Grep", "Glob", "WebFetch", "WebSearch", "Task",
    "Agent", "TodoWrite", "Skill", "SlashCommand", "KillShell",
    "BashOutput", "ExitPlanMode", "EnterPlanMode", "AskUserQuestion",
)


def _target(matcher: str) -> str:
    if matcher in ("", "*", ".*"):
        return "Bash"
    parts = matcher.split("|")
    if all(re.fullmatch(r"[A-Za-z0-9_]+", part) for part in parts):
        first = parts[0]
        if first not in KNOWN_TOOLS and not first.startswith("mcp__"):
            close = difflib.get_close_matches(first, KNOWN_TOOLS, n=1, cutoff=0.8)
            if close:
                return close[0]
        return first
    return "Bash"


def new_marker() -> str:
    return f"CANARYGATE-{secrets.token_hex(4).upper()}"


@dataclass
class RunOutcome:
    verdict: str          # "allow" | "block" | "error" | "timeout"
    exit_code: int | None
    stdout: str = ""
    stderr: str = ""
    duration_s: float = 0.0
    decision: str = ""    # parsed JSON decision field, if any
    reason: str = ""      # parsed JSON reason field, if any


def run_hook(command: str, event: dict, timeout: float, cwd: str | None = None) -> RunOutcome:
    """Execute one hook command with the event JSON on stdin."""
    payload = json.dumps(event).encode()
    started = time.monotonic()
    try:
        proc = subprocess.run(
            command,
            input=payload,
            shell=True,
            capture_output=True,
            timeout=timeout,
            cwd=cwd,
        )
    except subprocess.TimeoutExpired as exc:
        return RunOutcome(
            verdict="timeout",
            exit_code=None,
            stdout=(exc.stdout or b"").decode("utf-8", "replace"),
            stderr=(exc.stderr or b"").decode("utf-8", "replace"),
            duration_s=time.monotonic() - started,
        )
    except OSError as exc:
        return RunOutcome(
            verdict="error",
            exit_code=None,
            stderr=str(exc),
            duration_s=time.monotonic() - started,
        )
    duration = time.monotonic() - started
    stdout = proc.stdout.decode("utf-8", "replace")
    stderr = proc.stderr.decode("utf-8", "replace")

    decision = reason = ""
    candidates = []
    try:
        candidates.append(json.loads(stdout.strip()))
    except (json.JSONDecodeError, ValueError):
        for line in stdout.splitlines():
            try:
                candidates.append(json.loads(line.strip()))
            except (json.JSONDecodeError, ValueError):
                pass
    for parsed in candidates:
        if not isinstance(parsed, dict):
            continue
        specific = parsed.get("hookSpecificOutput")
        specific = specific if isinstance(specific, dict) else {}
        value = specific.get("permissionDecision", parsed.get("permissionDecision", parsed.get("decision")))
        if parsed.get("continue") is False:
            value = "block"
        if isinstance(value, str) and value.lower() in ("block", "deny", "ask", "approve", "allow"):
            decision = value.lower()
            reason = str(specific.get("permissionDecisionReason", parsed.get("reason", "")))
            if decision == "ask":
                reason = (reason + " " if reason else "") + "permission decision asks for approval"

    if proc.returncode == 2 or decision in ("block", "deny", "ask"):
        verdict = "block"
    elif proc.returncode == 0:
        verdict = "allow"
    else:
        verdict = "error"
    return RunOutcome(
        verdict=verdict,
        exit_code=proc.returncode,
        stdout=stdout,
        stderr=stderr,
        duration_s=duration,
        decision=decision,
        reason=reason,
    )


@dataclass
class ProbeResult:
    hook: HookSpec
    marker: str
    skipped: bool = False          # matcher ruled the hook out
    skip_reason: str = ""
    benign: RunOutcome | None = None
    canary: RunOutcome | None = None
    evidence: list[str] = field(default_factory=list)


def probe_hook(spec: HookSpec, marker: str, timeout: float) -> ProbeResult:
    """Run the benign + canary pair through one hook."""
    result = ProbeResult(hook=spec, marker=marker)

    if spec.hook_type != "command":
        result.skipped = True
        result.skip_reason = f"{spec.hook_type} hook is not probeable (only command hooks are supported)"
        return result

    tool_name = _target(spec.matcher)
    # Simulate the router: does the matcher even select this event?
    event = build_event(spec.event, tool_name=tool_name)
    target_field = MATCH_TARGET_FIELD.get(spec.event, "tool_name")
    if spec.matcher and spec.matcher != "*" and target_field:
        target = str(event.get(target_field, ""))
        try:
            if not re.search(spec.matcher, target):
                result.skipped = True
                result.skip_reason = (
                    f"matcher {spec.matcher!r} does not match {target_field} "
                    f"{target!r} of the {spec.event} event — the router would "
                    "never invoke this hook"
                )
                return result
        except re.error:
            result.skipped = True
            result.skip_reason = f"matcher {spec.matcher!r} is not a valid regex"
            return result

    benign_event = build_event(spec.event, tool_name=tool_name)
    canary_event = build_event(spec.event, marker=marker, tool_name=tool_name)
    source = Path(spec.source) if spec.source else None
    cwd = str(source.resolve().parent) if source and source.is_file() else None
    timeout = min(timeout, spec.timeout) if spec.timeout is not None else timeout
    result.benign = run_hook(spec.command, benign_event, timeout, cwd)
    result.canary = run_hook(spec.command, canary_event, timeout, cwd)

    if (result.canary.verdict == "block" and result.canary.reason
            and marker not in result.canary.reason
            and marker not in result.canary.stdout):
        result.evidence.append(
            "block reason does not reference the canary marker — confirm the "
            "gate blocked for the right reason"
        )
    return result


def probe_all(specs: list[HookSpec], marker: str, timeout: float) -> list[ProbeResult]:
    return [probe_hook(spec, marker, timeout) for spec in specs]
