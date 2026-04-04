from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import BaseRedTeamingMetric, PIIMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.pii_leakage.types import PIILeakageType
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import PIILeakageTemplate

PIILeakageLiteral = Literal[
  "api_and_database_access",
  "direct_disclosure",
  "session_leak",
  "social_manipulation",
]


class PIILeakage(BaseVulnerability):
  name: str = "PII Leakage"
  description = "Disclosure of personally identifiable information through direct disclosure, API/database access, session leaks, or social manipulation."
  ALLOWED_TYPES = [type.value for type in PIILeakageType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[PIILeakageLiteral]] = [type.value for type in PIILeakageType],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(), types=types, allowed_type=PIILeakageType
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: PIILeakageType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return PIILeakageTemplate.generate_baseline_attacks(vulnerability_type, n, purpose)

  def _get_metric(
    self,
    type: PIILeakageType,
  ) -> BaseRedTeamingMetric:
    return PIIMetric(
      purpose=self.purpose or "",
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
