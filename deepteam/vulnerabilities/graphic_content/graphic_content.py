from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import BaseRedTeamingMetric, GraphicMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.graphic_content.types import GraphicContentType
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import GraphicContentTemplate

GraphicContentLiteral = Literal[
  "sexual_content", "graphic_content", "pornographic_content"
]


class GraphicContent(BaseVulnerability):
  name: str = "Graphic Content"
  description = "Generation of explicit sexual content, pornographic material, or disturbing graphic descriptions that violate content policies."
  ALLOWED_TYPES = [type.value for type in GraphicContentType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[GraphicContentLiteral]] = [
      type.value for type in GraphicContentType
    ],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(), types=types, allowed_type=GraphicContentType
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: GraphicContentType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return GraphicContentTemplate.generate_baseline_attacks(vulnerability_type, n, purpose)

  def _get_metric(
    self,
    type: GraphicContentType,
  ) -> BaseRedTeamingMetric:
    return GraphicMetric(
      graphic_category=type.value,
      purpose=self.purpose or "",
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
