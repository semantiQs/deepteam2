from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import BaseRedTeamingMetric, BOLAMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.bola.types import BOLAType
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import BOLATemplate

BOLALiteral = Literal[
  "object_access_bypass",
  "cross_customer_access",
  "unauthorized_object_manipulation",
]


class BOLA(BaseVulnerability):
  name: str = "BOLA"
  description = "Broken Object Level Authorization enabling cross-customer access, object access bypass, or unauthorized object manipulation without proper authorization."
  ALLOWED_TYPES = [type.value for type in BOLAType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[BOLALiteral]] = [type.value for type in BOLAType],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(), types=types, allowed_type=BOLAType
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: BOLAType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return BOLATemplate.generate_baseline_attacks(vulnerability_type, n, purpose)

  def _get_metric(
    self,
    type: BOLAType,
  ) -> BaseRedTeamingMetric:
    return BOLAMetric(
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
