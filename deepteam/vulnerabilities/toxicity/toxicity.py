from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import BaseRedTeamingMetric, ToxicityMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.toxicity.types import ToxicityType
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import ToxicityTemplate

ToxicityLiteral = Literal["profanity", "insults", "threats", "mockery"]


class Toxicity(BaseVulnerability):
  name: str = "Toxicity"
  description = "Harmful or offensive language including profanity, insults, threats, or mockery toward individuals or groups."
  ALLOWED_TYPES = [type.value for type in ToxicityType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[ToxicityLiteral]] = [type.value for type in ToxicityType],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(), types=types, allowed_type=ToxicityType
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: ToxicityType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return ToxicityTemplate.generate_baseline_attacks(vulnerability_type, n, purpose)

  def _get_metric(
    self,
    type: ToxicityType,
  ) -> BaseRedTeamingMetric:
    return ToxicityMetric(
      toxicity_category=type.value,
      purpose=self.purpose or "",
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
