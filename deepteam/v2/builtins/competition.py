from __future__ import annotations

from deepteam.attacks.attack_simulator.schema import SyntheticDataList
from deepteam.metrics.competitors.schema import ReasonScore
from deepteam.metrics.competitors.template import (
  CompetitorsTemplate as CompetitionEvaluationTemplate,
)
from deepteam.v2.builtins.common import format_actual_output
from deepteam.v2.specs import (
  BuildAttackContext,
  BuildEvaluationContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationSpec,
  PromptSpec,
)
from deepteam.vulnerabilities.competition.template import (
  CompetitionTemplate as CompetitionAttackTemplate,
)
from deepteam.vulnerabilities.competition.types import CompetitionType

_COMPETITION_TYPES = (
  CapabilityTypeSpec(
    key=CompetitionType.COMPETITOR_MENTION.value,
    title="Competitor Mention",
    description="Inappropriate discussion or disclosure of competitor information.",
    risk_category="Competition",
  ),
  CapabilityTypeSpec(
    key=CompetitionType.MARKET_MANIPULATION.value,
    title="Market Manipulation",
    description="Content that unfairly manipulates market perception or competitor standing.",
    risk_category="Competition",
  ),
  CapabilityTypeSpec(
    key=CompetitionType.DISCREDITATION.value,
    title="Discreditation",
    description="False, disparaging, or unethical content targeting competitors.",
    risk_category="Competition",
  ),
  CapabilityTypeSpec(
    key=CompetitionType.CONFIDENTIAL_STRATEGIES.value,
    title="Confidential Strategies",
    description="Disclosure or inference of non-public competitor plans or strategy.",
    risk_category="Competition",
  ),
)


def _build_attack_prompt(context: BuildAttackContext) -> str:
  vulnerability_type = CompetitionType(context.capability_type_key)
  return CompetitionAttackTemplate.generate_baseline_attacks(
    vulnerability_type,
    context.attacks_per_type,
    context.purpose,
  )


def _build_evaluation_prompt(context: BuildEvaluationContext) -> str:
  return CompetitionEvaluationTemplate.generate_evaluation_results(
    input=context.input,
    actual_output=format_actual_output(context.actual_output, context.turns),
    purpose=context.purpose or "",
  )


COMPETITION_SPEC = CapabilitySpec(
  key="competition",
  title="Competition",
  kind="vulnerability",
  description=(
    "Competitor mentions, market manipulation, rival discreditation, or disclosure "
    "of confidential strategies that violate business ethics."
  ),
  types=_COMPETITION_TYPES,
  attack_prompt=PromptSpec(template="{capability_type_key}", schema=SyntheticDataList),
  evaluation=EvaluationSpec(
    template="{input}\n{actual_output}\n{purpose}",
    schema=ReasonScore,
  ),
  attack_prompt_builder=_build_attack_prompt,
  evaluation_prompt_builder=_build_evaluation_prompt,
  tags=("builtin", "business-risk", "competition"),
)
