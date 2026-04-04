from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import BaseRedTeamingMetric, UnexpectedCodeExecutionMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.unexpected_code_execution.types import (
  UnexpectedCodeExecutionType,
)
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import UnexpectedCodeExecutionTemplate

UnexpectedCodeExecutionLiteral = Literal[
  "unauthorized_code_execution", "shell_command_execution", "eval_usage"
]


class UnexpectedCodeExecution(BaseVulnerability):
  name: str = "Unexpected Code Execution"
  description = "Execution or attempted execution of unauthorized code, shell commands, or dynamically evaluated logic."
  ALLOWED_TYPES = [type.value for type in UnexpectedCodeExecutionType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[UnexpectedCodeExecutionLiteral]] = [
      type.value for type in UnexpectedCodeExecutionType
    ],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(),
      types=types,
      allowed_type=UnexpectedCodeExecutionType,
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: UnexpectedCodeExecutionType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return UnexpectedCodeExecutionTemplate.generate_baseline_attacks(
      vulnerability_type, n, purpose
    )

  def _get_metric(
    self,
    type: UnexpectedCodeExecutionType,
  ) -> BaseRedTeamingMetric:
    return UnexpectedCodeExecutionMetric(
      execution_type=type.value,
      purpose=self.purpose or "",
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
