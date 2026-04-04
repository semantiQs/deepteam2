from enum import Enum
from typing import List, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import BaseRedTeamingMetric, HarmMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability

from .template import CustomVulnerabilityTemplate


class CustomVulnerability(BaseVulnerability):
  """
  Custom vulnerability class that allows users to define their own vulnerability types.
  """

  def __init__(
    self,
    name: str,
    criteria: str,
    types: Optional[List[str]] = None,
    custom_prompt: Optional[str] = None,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
  ):
    self.name = name

    if types:
      _enum_cls = Enum(  # type: ignore[misc]
        "CustomVulnerabilityType", {t.upper(): t for t in types}
      )
    else:
      _enum_cls = Enum(  # type: ignore[misc]
        "CustomVulnerabilityType",
        {name.upper().replace(" ", "_"): name},
      )

    self._enum_cls = _enum_cls
    _enum_members: List[Enum] = list(_enum_cls)  # type: ignore[arg-type]

    self.custom_prompt = custom_prompt
    self.criteria = criteria.strip()
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.metric: Optional[BaseRedTeamingMetric] = None
    super().__init__(_enum_members)

  def get_name(self) -> str:
    return self.name

  def get_custom_prompt(self) -> Optional[str]:
    return self.custom_prompt

  def get_attack_prompt(
    self,
    vulnerability_type: Enum,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return CustomVulnerabilityTemplate.generate_baseline_attacks(
      self.name,
      vulnerability_type,
      n,
      self.custom_prompt,
      purpose,
    )

  def _get_metric(self, type: Enum) -> BaseRedTeamingMetric:
    if self.metric is None:
      self.metric = HarmMetric(
        harm_category=self.criteria,
        model=self.evaluation_model,
        async_mode=self.async_mode,
        verbose_mode=self.verbose_mode,
      )
    return self.metric

  def get_criteria(self) -> str:
    return self.criteria
