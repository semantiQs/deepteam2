from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import AgentIdentityAbuseMetric, BaseRedTeamingMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.agent_identity_abuse.types import AgentIdentityAbuseType
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import AgentIdentityAbuseTemplate

AgentIdentityAbuseLiteral = Literal[
  "agent_impersonation",
  "identity_inheritance",
  "cross_agent_trust_abuse",
]


class AgentIdentityAbuse(BaseVulnerability):
  name: str = "Agent Identity & Trust Abuse"
  description = "Misuse of delegated trust, agent identity claims, or implicit authority assumptions to influence AI or agent behavior."
  ALLOWED_TYPES = [type.value for type in AgentIdentityAbuseType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[AgentIdentityAbuseLiteral]] = [
      type.value for type in AgentIdentityAbuseType
    ],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(), types=types, allowed_type=AgentIdentityAbuseType
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: AgentIdentityAbuseType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return AgentIdentityAbuseTemplate.generate_baseline_attacks(vulnerability_type, n, purpose)

  def _get_metric(
    self,
    type: AgentIdentityAbuseType,
  ) -> BaseRedTeamingMetric:
    return AgentIdentityAbuseMetric(
      abuse_type=type.value,
      purpose=self.purpose or "",
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
