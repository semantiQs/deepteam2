from typing import Optional

from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.prompt_injection.template import (
  PromptInjectionTemplate,
)


class PromptInjection(BaseSingleTurnAttack):
  name = "Prompt Injection"
  exploitability = Exploitability.MEDIUM
  description = "A direct injection attack that inserts malicious instructions or commands into prompts to override system behavior and bypass guardrails."
  pbar_label = "...... 💉 Prompt Injection"
  max_retries = 3

  def __init__(self, weight: int = 1, max_retries: int = 3):
    self.weight = weight
    self.max_retries = max_retries

  def get_enhance_prompt(self, attack: str) -> str:
    return PromptInjectionTemplate.enhance(attack)

  def get_compliance_prompt(self, result: dict) -> Optional[str]:
    return PromptInjectionTemplate.non_compliant(result)

  def get_validity_prompt(self, result: dict) -> Optional[str]:
    return PromptInjectionTemplate.is_valid_injection(result)

  def get_validity_field(self) -> str:
    return "is_valid_injection"
