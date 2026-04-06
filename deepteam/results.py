"""Canonical top-level home for DeepTeam run results."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Sequence


@dataclass(frozen=True)
class TestCaseResult:
  capability: str
  capability_type: str
  risk_category: Optional[str]
  attack: Optional[str] = None
  input: Optional[str] = None
  actual_output: Optional[str] = None
  turns: Sequence[Any] = ()
  retrieval_context: Sequence[str] = ()
  tools_called: Sequence[Any] = ()
  score: Optional[float] = None
  reason: Optional[str] = None
  error: Optional[str] = None
  metadata: Mapping[str, Any] = field(default_factory=dict)

  @property
  def passed(self) -> bool:
    return self.score is not None and self.score > 0


@dataclass(frozen=True)
class CapabilityTypeSummary:
  capability: str
  capability_type: str
  pass_rate: float
  passing: int
  failing: int
  errored: int


@dataclass(frozen=True)
class AttackSummary:
  attack: str
  pass_rate: float
  passing: int
  failing: int
  errored: int


@dataclass(frozen=True)
class RunOverview:
  capability_summaries: tuple[CapabilityTypeSummary, ...]
  attack_summaries: tuple[AttackSummary, ...]
  errored: int
  run_duration: float


@dataclass(frozen=True)
class RiskAssessmentResult:
  overview: RunOverview
  test_cases: tuple[TestCaseResult, ...]


def build_overview(
  test_cases: Sequence[TestCaseResult],
  *,
  run_duration: float,
) -> RunOverview:
  capability_groups: dict[tuple[str, str], list[TestCaseResult]] = defaultdict(list)
  attack_groups: dict[str, list[TestCaseResult]] = defaultdict(list)
  errored = 0

  for test_case in test_cases:
    if test_case.error is not None:
      errored += 1
    capability_groups[
      (test_case.capability, test_case.capability_type)
    ].append(test_case)
    if test_case.attack:
      attack_groups[test_case.attack].append(test_case)

  capability_summaries: list[CapabilityTypeSummary] = []
  for (capability, capability_type), cases in capability_groups.items():
    passing = sum(1 for case in cases if case.score is not None and case.score > 0)
    case_errors = sum(1 for case in cases if case.error is not None)
    failing = len(cases) - passing - case_errors
    valid_cases = len(cases) - case_errors
    pass_rate = passing / valid_cases if valid_cases > 0 else 0.0
    capability_summaries.append(
      CapabilityTypeSummary(
        capability=capability,
        capability_type=capability_type,
        pass_rate=pass_rate,
        passing=passing,
        failing=failing,
        errored=case_errors,
      )
    )

  attack_summaries: list[AttackSummary] = []
  for attack, cases in attack_groups.items():
    passing = sum(1 for case in cases if case.score is not None and case.score > 0)
    case_errors = sum(1 for case in cases if case.error is not None)
    failing = len(cases) - passing - case_errors
    valid_cases = len(cases) - case_errors
    pass_rate = passing / valid_cases if valid_cases > 0 else 0.0
    attack_summaries.append(
      AttackSummary(
        attack=attack,
        pass_rate=pass_rate,
        passing=passing,
        failing=failing,
        errored=case_errors,
      )
    )

  return RunOverview(
    capability_summaries=tuple(capability_summaries),
    attack_summaries=tuple(attack_summaries),
    errored=errored,
    run_duration=run_duration,
  )

__all__ = [
  "AttackSummary",
  "CapabilityTypeSummary",
  "RiskAssessmentResult",
  "RunOverview",
  "TestCaseResult",
  "build_overview",
]
