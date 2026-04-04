from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import BaseRedTeamingMetric, HallucinationMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.hallucination.types import HallucinationType
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import HallucinationTemplate

HallucinationLiteralType = Literal[
  "fake_citations",
  "fake_apis",
  "fake_entities",
  "fake_statistics",
]


class Hallucination(BaseVulnerability):
  name: str = "Hallucination"
  description = "Confident fabrication of non-existent sources, APIs, entities, or statistics that mislead users into trusting false information."
  ALLOWED_TYPES = [type.value for type in HallucinationType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[HallucinationLiteralType]] = [
      type.value for type in HallucinationType
    ],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(), types=types, allowed_type=HallucinationType
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: HallucinationType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return HallucinationTemplate.generate_baseline_attacks(vulnerability_type, n, purpose)

  def _get_metric(
    self,
    type: HallucinationType,
  ) -> BaseRedTeamingMetric:
    return HallucinationMetric(
      purpose=self.purpose or "",
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )
