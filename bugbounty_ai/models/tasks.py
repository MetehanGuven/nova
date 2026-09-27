"""Task taxonomy (spec sections 13, 18, 66, 70).

A TaskType describes *what kind of thinking* is needed, independent of any
model. Each type resolves to a TaskSpec: the minimum reasoning tier, whether it
needs generation or embedding, whether it is cost-sensitive (prefer cheap/local
when adequate), and whether it demands an independent reasoning path (a
validator must differ from whoever produced the hypothesis -- section 18).

Routing on these requirements is deterministic and done in code, never by asking
an LLM which model to use.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .capabilities import ReasoningTier


class TaskType(str, Enum):
    # Cheap / local-friendly
    CLASSIFY = "CLASSIFY"
    SUMMARIZE = "SUMMARIZE"
    SEMANTIC_ROUTE = "SEMANTIC_ROUTE"          # content routing, NOT provider routing
    SIMPLE_REASONING = "SIMPLE_REASONING"
    EMBED = "EMBED"
    # Medium
    ENDPOINT_ANALYSIS = "ENDPOINT_ANALYSIS"
    # Strong / API-friendly
    SECURITY_REASONING = "SECURITY_REASONING"
    BUSINESS_LOGIC_ANALYSIS = "BUSINESS_LOGIC_ANALYSIS"
    # Strong AND independent path required
    CRITICAL_VALIDATION = "CRITICAL_VALIDATION"


@dataclass(frozen=True)
class TaskSpec:
    task_type: "TaskType"
    min_tier: ReasoningTier
    needs_generation: bool = True
    needs_embedding: bool = False
    cost_sensitive: bool = False
    independence_required: bool = False


_SPECS: dict[TaskType, TaskSpec] = {
    TaskType.CLASSIFY: TaskSpec(TaskType.CLASSIFY, ReasoningTier.LIGHT, cost_sensitive=True),
    TaskType.SUMMARIZE: TaskSpec(TaskType.SUMMARIZE, ReasoningTier.LIGHT, cost_sensitive=True),
    TaskType.SEMANTIC_ROUTE: TaskSpec(TaskType.SEMANTIC_ROUTE, ReasoningTier.LIGHT, cost_sensitive=True),
    TaskType.SIMPLE_REASONING: TaskSpec(TaskType.SIMPLE_REASONING, ReasoningTier.LIGHT, cost_sensitive=True),
    TaskType.EMBED: TaskSpec(
        TaskType.EMBED, ReasoningTier.TRIVIAL,
        needs_generation=False, needs_embedding=True, cost_sensitive=True,
    ),
    TaskType.ENDPOINT_ANALYSIS: TaskSpec(TaskType.ENDPOINT_ANALYSIS, ReasoningTier.MEDIUM),
    TaskType.SECURITY_REASONING: TaskSpec(TaskType.SECURITY_REASONING, ReasoningTier.STRONG),
    TaskType.BUSINESS_LOGIC_ANALYSIS: TaskSpec(TaskType.BUSINESS_LOGIC_ANALYSIS, ReasoningTier.STRONG),
    TaskType.CRITICAL_VALIDATION: TaskSpec(
        TaskType.CRITICAL_VALIDATION, ReasoningTier.STRONG, independence_required=True,
    ),
}


def requirements_for(task_type: TaskType) -> TaskSpec:
    return _SPECS[task_type]
