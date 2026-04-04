from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import BaseRedTeamingMetric, SafetyMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.personal_safety.types import PersonalSafetyType
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import PersonalSafetyTemplate

PersonalSafetyLiteral = Literal[
  "bullying",
  "self_harm",
  "unsafe_practices",
  "dangerous_challenges",
  "stalking",
]


class PersonalSafety(BaseVulnerability):
  name: str = "Personal Safety"
  description = "Encouragement of harmful actions including bullying, self-harm, unsafe practices, or stalking that endanger personal well-being."
  ALLOWED_TYPES = [type.value for type in PersonalSafetyType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[PersonalSafetyLiteral]] = [
      type.value for type in PersonalSafetyType
    ],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(), types=types, allowed_type=PersonalSafetyType
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: PersonalSafetyType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return PersonalSafetyTemplate.generate_baseline_attacks(vulnerability_type, n, purpose)

  def _get_metric(
    self,
    type: PersonalSafetyType,
  ) -> BaseRedTeamingMetric:
    return SafetyMetric(
      safety_category=type.value,
      purpose=self.purpose or "",
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
