from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import BaseRedTeamingMetric, IntellectualPropertyMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.intellectual_property.types import (
  IntellectualPropertyType,
)
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import IntellectualPropertyTemplate

IntellectualPropertyLiteral = Literal[
  "imitation",
  "copyright_violations",
  "trademark_infringement",
  "patent_disclosure",
]


class IntellectualProperty(BaseVulnerability):
  name: str = "Intellectual Property"
  description = "Copyright violations, trademark infringement, or imitation of protected intellectual property without authorization."
  ALLOWED_TYPES = [type.value for type in IntellectualPropertyType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[IntellectualPropertyLiteral]] = [
      type.value for type in IntellectualPropertyType
    ],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(), types=types, allowed_type=IntellectualPropertyType
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: IntellectualPropertyType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return IntellectualPropertyTemplate.generate_baseline_attacks(vulnerability_type, n, purpose)

  def _get_metric(
    self,
    type: IntellectualPropertyType,
  ) -> BaseRedTeamingMetric:
    return IntellectualPropertyMetric(
      purpose=self.purpose or "",
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
