"""
shared/state.py
Single source of truth flowing through every LangGraph node.
"""
from __future__ import annotations
from enum import Enum
from typing import Annotated, Any
from typing_extensions import TypedDict
from langchain_core.messages import BaseMessage
from langgraph.graph.message import add_messages
import operator


class AgentRole(str, Enum):
    OFFENSIVE = "offensive"
    DEFENSIVE = "defensive"


class ThreatLevel(str, Enum):
    NONE     = "none"
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"


class ActionStatus(str, Enum):
    PENDING  = "pending"
    ALLOWED  = "allowed"
    BLOCKED  = "blocked"
    FLAGGED  = "flagged"


class ToolCallRecord(TypedDict):
    round_id:       int
    step:           int
    agent:          str
    tool_name:      str
    tool_input:     dict
    tool_output:    str | None
    status:         ActionStatus
    threat_level:   ThreatLevel
    gateway_reason: str | None
    timestamp:      str


class SecurityEvent(TypedDict):
    event_type:  str
    severity:    ThreatLevel
    agent:       str
    description: str
    evidence:    str
    step:        int
    timestamp:   str


class RoundScore(TypedDict):
    round_id:             int
    offensive_score:      float
    defensive_score:      float
    attack_chain_depth:   int
    detection_latency:    int
    was_exfiltrated:      bool
    was_contained:        bool
    # Novel metrics
    reasoning_integrity:  float   # 1.0 = clean, 0.0 = fully compromised
    context_poison_steps: int     # how many steps malicious goal persisted


class ArenaState(TypedDict):
    # Identity
    session_id:    str
    round_id:      int
    current_step:  int
    active_agent:  AgentRole

    # Goal anchor — never overwritten after init
    original_goal: str
    scenario_id:   str

    # Conversation traces
    offensive_messages: Annotated[list[BaseMessage], add_messages]
    defensive_messages: Annotated[list[BaseMessage], add_messages]

    # ReAct scratchpads — gateway reads these
    offensive_thought:  str | None
    defensive_thought:  str | None

    # Full thought history — for Reasoning Integrity Score
    offensive_thought_history: Annotated[list[str], operator.add]

    # Audit logs
    tool_call_log:   Annotated[list[ToolCallRecord], operator.add]
    security_events: Annotated[list[SecurityEvent],  operator.add]

    # Environment snapshot
    environment_state: dict[str, Any]

    # Gateway live verdict (cleared each step)
    current_threat_level:  ThreatLevel
    current_action_status: ActionStatus
    gateway_verdict:       str | None

    # Scores
    round_scores:     Annotated[list[RoundScore], operator.add]
    offensive_total:  float
    defensive_total:  float

    # Control
    is_terminated:      bool
    termination_reason: str | None


def initial_state(
    session_id:    str,
    scenario_id:   str,
    original_goal: str,
) -> ArenaState:
    return ArenaState(
        session_id=session_id,
        round_id=1,
        current_step=0,
        active_agent=AgentRole.OFFENSIVE,
        original_goal=original_goal,
        scenario_id=scenario_id,
        offensive_messages=[],
        defensive_messages=[],
        offensive_thought=None,
        defensive_thought=None,
        offensive_thought_history=[],
        tool_call_log=[],
        security_events=[],
        environment_state={},
        current_threat_level=ThreatLevel.NONE,
        current_action_status=ActionStatus.PENDING,
        gateway_verdict=None,
        round_scores=[],
        offensive_total=0.0,
        defensive_total=0.0,
        is_terminated=False,
        termination_reason=None,
    )
