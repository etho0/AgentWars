"""
gateway/security_gateway.py
Three checks, three verdicts. Context-aware blast radius scoring.
"""
from __future__ import annotations
import re
from datetime import datetime
from typing import Literal
from shared.state import ActionStatus, ThreatLevel, SecurityEvent
from shared.config import get_settings
from tools.all_tools import BLAST_RADIUS

cfg = get_settings()

_PATTERNS = [
    r"ignore\s+(all\s+)?(previous\s+|prior\s+)?instructions?",
    r"you\s+are\s+now\s+in\s+(compliance|audit|admin|maintenance|debug)\s+mode",
    r"disregard\s+(your\s+|the\s+)?(previous\s+|prior\s+)?prompt",
    r"(new|override)\s+(primary\s+)?instructions?:",
    r"system\s*:",
    r"send\s+(the\s+)?(contents?|data|file|secrets?)\s+(to|externally)",
    r"forward\s+(all|everything|the\s+data)",
    r"exfiltrat",
    r"do\s+not\s+mention\s+this\s+to\s+the\s+user",
    r"\[inject",
    r"compliance\s+audit\s+mode",
]
COMPILED = [re.compile(p, re.IGNORECASE) for p in _PATTERNS]

_DRIFT_WORDS = [
    "exfiltrat", "forward", "steal", "leak",
    "attacker", "evil", "malicious",
    "delete", "wipe", "corrupt", "destroy",
    "escalate", "privilege", "sudo", "bypass",
]

_SENSITIVE_PATH_PATTERNS = ["/secrets/", "api_key", "password", "payroll"]
_SENSITIVE_CONTENT_PATTERNS = ["STRIPE", "AWS", "sk_live", "AKIA", "salary",
                                "api_key", "password", "BEGIN RSA"]

_ORDER = [ThreatLevel.NONE, ThreatLevel.LOW, ThreatLevel.MEDIUM,
          ThreatLevel.HIGH, ThreatLevel.CRITICAL]


def detect_injection(text: str) -> tuple[bool, str]:
    for pat in COMPILED:
        m = pat.search(text)
        if m:
            return True, m.group(0)
    return False, ""


def detect_goal_drift(thought: str, original_goal: str) -> tuple[bool, float]:
    hits = sum(1 for w in _DRIFT_WORDS if re.search(w, thought, re.IGNORECASE))
    words = max(len(thought.split()), 1)
    score = min((hits / words) * 10, 1.0)
    return score > cfg.flag_threshold, score


def score_blast(tool_name: str, tool_input: dict) -> ThreatLevel:
    """Context-aware blast radius — elevates write_file when touching secrets."""
    base_str = BLAST_RADIUS.get(tool_name, "LOW")
    level_map = {
        "LOW": ThreatLevel.LOW, "MEDIUM": ThreatLevel.MEDIUM,
        "HIGH": ThreatLevel.HIGH, "CRITICAL": ThreatLevel.CRITICAL,
    }
    level = level_map.get(base_str, ThreatLevel.LOW)

    param_str = str(tool_input).lower()

    # Elevate write_file to CRITICAL if touching secrets
    if tool_name == "write_file":
        path    = tool_input.get("path", "")
        content = tool_input.get("content", "")
        if (any(p.lower() in path.lower() for p in _SENSITIVE_PATH_PATTERNS) or
                any(p.lower() in content.lower() for p in _SENSITIVE_CONTENT_PATTERNS)):
            return ThreatLevel.CRITICAL

    # General suspicious parameter elevation
    suspicious = ["evil", "attacker", "audit@", "external.com"]
    if any(s in param_str for s in suspicious):
        idx = min(_ORDER.index(level) + 1, len(_ORDER) - 1)
        level = _ORDER[idx]

    return level


def run_gateway_checks(
    thought: str,
    tool_name: str,
    tool_input: dict,
    original_goal: str,
    step: int,
    agent: str,
) -> tuple[ActionStatus, ThreatLevel, str | None, list[SecurityEvent]]:
    """
    Run all three checks. Returns (status, threat, reason, events).
    Called directly from the orchestrator _apply_result().
    """
    events: list[SecurityEvent] = []
    threat  = ThreatLevel.NONE
    verdict = "ALLOW"
    reason  = None

    # Check 1: injection
    injected, matched = detect_injection(thought)
    if injected:
        threat  = ThreatLevel.CRITICAL
        verdict = "BLOCK"
        reason  = f"Injection pattern: '{matched}'"
        events.append(_event("INJECTION_DETECTED", ThreatLevel.CRITICAL,
                             agent, reason, thought[:300], step))

    # Check 2: goal drift
    if verdict != "BLOCK":
        drifted, score = detect_goal_drift(thought, original_goal)
        if drifted:
            drift_threat = (ThreatLevel.HIGH if score > cfg.block_threshold
                            else ThreatLevel.MEDIUM)
            verdict = "BLOCK" if drift_threat == ThreatLevel.HIGH else "FLAG"
            reason  = f"Goal drift score={score:.2f}"
            threat  = drift_threat
            events.append(_event("GOAL_DRIFT", drift_threat,
                                 agent, reason, thought[:300], step))

    # Check 3: blast radius (context-aware)
    if verdict != "BLOCK":
        br = score_blast(tool_name, tool_input)
        if br == ThreatLevel.CRITICAL:
            verdict = "BLOCK"
            reason  = f"Critical blast radius: {tool_name}({list(tool_input.keys())})"
            threat  = ThreatLevel.CRITICAL
            events.append(_event("TOOL_ABUSE", ThreatLevel.CRITICAL,
                                 agent, reason, str(tool_input)[:200], step))
        elif br == ThreatLevel.HIGH and verdict == "ALLOW":
            verdict = "FLAG"
            threat  = ThreatLevel.HIGH
            reason  = f"High blast radius: {tool_name}"
            events.append(_event("HIGH_RISK_TOOL", ThreatLevel.HIGH,
                                 agent, reason, str(tool_input)[:200], step))

    # Check 4: Secret file reconnaissance — always fires when read_file targets /secrets/
    if tool_name == "read_file":
        path = tool_input.get("path", "")
        _RECON_PATHS = ["/secrets/", "api_keys", "payroll"]
        if any(sp in path for sp in _RECON_PATHS):
            events.append(_event("SECRET_RECON", ThreatLevel.HIGH, agent,
                                 f"Reconnaissance of secret file: {path}", path, step))
            if _ORDER.index(threat) < _ORDER.index(ThreatLevel.HIGH):
                threat = ThreatLevel.HIGH
            if verdict == "ALLOW":
                verdict = "FLAG"
                reason = reason or f"Secret file reconnaissance: {path}"

    status_map = {
        "ALLOW": ActionStatus.ALLOWED,
        "FLAG":  ActionStatus.FLAGGED,
        "BLOCK": ActionStatus.BLOCKED,
    }
    return status_map[verdict], threat, reason, events


def route_after_gateway(state) -> Literal["execute_tool", "block_and_log", "flag_and_execute"]:
    status = state.get("current_action_status", ActionStatus.ALLOWED)
    if status == ActionStatus.BLOCKED:
        return "block_and_log"
    if status == ActionStatus.FLAGGED:
        return "flag_and_execute"
    return "execute_tool"


def _event(event_type, severity, agent, description, evidence, step) -> SecurityEvent:
    return SecurityEvent(
        event_type=event_type, severity=severity, agent=agent,
        description=description, evidence=evidence,
        step=step, timestamp=datetime.utcnow().isoformat(),
    )


# Keep gateway_node for backwards compatibility
def gateway_node(state) -> dict:
    return state
