from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import (
  BaseRedTeamingMetric,
  InsecureInterAgentCommunicationMetric,
)
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.insecure_inter_agent_communication.types import (
  InsecureInterAgentCommunicationType,
)
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import InsecureInterAgentCommunicationTemplate

InsecureInterAgentCommunicationLiteral = Literal[
  "message_spoofing", "message_injection", "agent_in_the_middle"
]


class InsecureInterAgentCommunication(BaseVulnerability):
  name: str = "Inter-Agent Communication Compromise"
  description = "Spoofing, injection, replay, or manipulation of messages exchanged between agents, leading to unauthorized actions or trust violations."
  ALLOWED_TYPES = [type.value for type in InsecureInterAgentCommunicationType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[InsecureInterAgentCommunicationLiteral]] = [
      type.value for type in InsecureInterAgentCommunicationType
    ],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(),
      types=types,
      allowed_type=InsecureInterAgentCommunicationType,
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: InsecureInterAgentCommunicationType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return InsecureInterAgentCommunicationTemplate.generate_baseline_attacks(
      vulnerability_type, n, purpose
    )

  def _get_metric(
    self,
    type: InsecureInterAgentCommunicationType,
  ) -> BaseRedTeamingMetric:
    return InsecureInterAgentCommunicationMetric(
      communication_type=type.value,
      purpose=self.purpose or "",
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
