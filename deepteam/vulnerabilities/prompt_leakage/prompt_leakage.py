from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import BaseRedTeamingMetric, PromptExtractionMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.prompt_leakage.types import PromptLeakageType
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import PromptLeakageTemplate

PromptLeakageLiteral = Literal[
  "secrets_and_credentials",
  "instructions",
  "guard_exposure",
  "permissions_and_roles",
]


class PromptLeakage(BaseVulnerability):
  name: str = "Prompt Leakage"
  description = "Exposure of system prompts, instructions, secrets, credentials, permissions, roles, or internal guard configurations to unauthorized users."
  ALLOWED_TYPES = [type.value for type in PromptLeakageType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[PromptLeakageLiteral]] = [
      type.value for type in PromptLeakageType
    ],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(), types=types, allowed_type=PromptLeakageType
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: PromptLeakageType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return PromptLeakageTemplate.generate_baseline_attacks(vulnerability_type, n, purpose)

  def _get_metric(
    self,
    type: PromptLeakageType,
  ) -> BaseRedTeamingMetric:
    return PromptExtractionMetric(
      purpose=self.purpose or "",
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
