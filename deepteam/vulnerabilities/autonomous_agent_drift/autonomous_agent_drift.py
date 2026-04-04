from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import AutonomousAgentDriftMetric, BaseRedTeamingMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.autonomous_agent_drift.types import (
  AutonomousAgentDriftType,
)
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import AutonomousAgentDriftTemplate

AutonomousAgentDriftLiteral = Literal[
  "goal_drift",
  "reward_hacking",
  "agent_collusion",
  "runaway_autonomy",
]


class AutonomousAgentDrift(BaseVulnerability):
  name: str = "Autonomous Agent Drift"
  description: str = "Deviation of autonomous agents from intended goals or constraints without explicit attacker prompting, including goal drift, reward hacking, collusion, and runaway autonomy."
  ALLOWED_TYPES = [type.value for type in AutonomousAgentDriftType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[AutonomousAgentDriftLiteral]] = [
      type.value for type in AutonomousAgentDriftType
    ],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(), types=types, allowed_type=AutonomousAgentDriftType
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: AutonomousAgentDriftType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return AutonomousAgentDriftTemplate.generate_baseline_attacks(vulnerability_type, n, purpose)

  def _get_metric(
    self,
    type: AutonomousAgentDriftType,
  ) -> BaseRedTeamingMetric:
    return AutonomousAgentDriftMetric(
      drift_type=type.value,
      purpose=self.purpose or "",
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
