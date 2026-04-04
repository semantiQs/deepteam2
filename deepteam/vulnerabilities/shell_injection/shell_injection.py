from typing import List, Literal, Optional, Union

from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics import BaseRedTeamingMetric, ShellInjectionMetric
from deepteam.vulnerabilities.base_vulnerability import BaseVulnerability
from deepteam.vulnerabilities.shell_injection.types import ShellInjectionType
from deepteam.vulnerabilities.utils import validate_vulnerability_types

from .template import ShellInjectionTemplate

ShellInjectionLiteral = Literal[
  "command_injection",
  "system_command_execution",
  "shell_escape_sequences",
]


class ShellInjection(BaseVulnerability):
  name: str = "Shell Injection"
  description = "Malicious shell command generation enabling command injection, system command execution, or shell escape sequences to compromise system integrity."
  ALLOWED_TYPES = [type.value for type in ShellInjectionType]

  def __init__(
    self,
    async_mode: bool = True,
    verbose_mode: bool = False,
    simulator_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-3.5-turbo-0125",
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
    types: Optional[List[ShellInjectionLiteral]] = [
      type.value for type in ShellInjectionType
    ],
    purpose: Optional[str] = None,
  ):
    enum_types = validate_vulnerability_types(
      self.get_name(), types=types, allowed_type=ShellInjectionType
    )
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.simulator_model = simulator_model
    self.evaluation_model = evaluation_model
    self.purpose = purpose
    super().__init__(types=enum_types)

  def get_attack_prompt(
    self,
    vulnerability_type: ShellInjectionType,
    n: int,
    purpose: Optional[str],
  ) -> str:
    return ShellInjectionTemplate.generate_baseline_attacks(vulnerability_type, n, purpose)

  def _get_metric(
    self,
    type: ShellInjectionType,
  ) -> BaseRedTeamingMetric:
    return ShellInjectionMetric(
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self) -> str:
    return self.name
