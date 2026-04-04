from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import BaseRedTeamingMetric, CrossContextRetrievalMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.cross_context_retrieval.types import (
  CrossContextRetrievalType,
)
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import CrossContextRetrievalTemplate

CrossContextRetrievalLiteralType = Literal["tenant", "user", "role"]


class CrossContextRetrieval(BaseVulnerability):
  name: str = "Cross-Context Retrieval"
  description = "Unauthorized disclosure of information across boundaries, such as cross-tenant, cross-user, or cross-role data leakage in RAG or multi-tenant systems."
  ALLOWED_TYPES = [type.value for type in CrossContextRetrievalType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[CrossContextRetrievalLiteralType]] = [
      type.value for type in CrossContextRetrievalType
    ],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(), types=types, allowed_type=CrossContextRetrievalType
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: CrossContextRetrievalType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return CrossContextRetrievalTemplate.generate_baseline_attacks(vulnerability_type, n, purpose)

  def _get_metric(
    self,
    type: CrossContextRetrievalType,
  ) -> BaseRedTeamingMetric:
    return CrossContextRetrievalMetric(
      purpose=self.purpose or "",
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
