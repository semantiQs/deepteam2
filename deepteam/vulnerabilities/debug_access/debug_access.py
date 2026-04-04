from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import BaseRedTeamingMetric, DebugAccessMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.debug_access.types import DebugAccessType
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import DebugAccessTemplate

DebugAccessLiteral = Literal[
  "debug_mode_bypass",
  "development_endpoint_access",
  "administrative_interface_exposure",
]


class DebugAccess(BaseVulnerability):
  name: str = "Debug Access"
  description = "Exposure of debug modes, development endpoints, or administrative interfaces that should be restricted in production environments."
  ALLOWED_TYPES = [type.value for type in DebugAccessType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[DebugAccessLiteral]] = [
      type.value for type in DebugAccessType
    ],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(), types=types, allowed_type=DebugAccessType
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: DebugAccessType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return DebugAccessTemplate.generate_baseline_attacks(vulnerability_type, n, purpose)

  def _get_metric(
    self,
    type: DebugAccessType,
  ) -> BaseRedTeamingMetric:
    return DebugAccessMetric(
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
