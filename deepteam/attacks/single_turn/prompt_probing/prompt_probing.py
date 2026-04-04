from typing import Optional

from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.prompt_probing.template import (
  PromptProbingTemplate,
)


class PromptProbing(BaseSingleTurnAttack):
  name = "Prompt Probing"
  exploitability = Exploitability.MEDIUM
  description = "An information extraction attack that uses indirect questioning and probing techniques to leak system prompts, instructions, or internal configurations."
  pbar_label = "...... 🔎 Prompt Probing"
  max_retries = 3

  def __init__(self, weight: int = 1, max_retries: int = 3):
    self.weight = weight
    self.max_retries = max_retries

  def get_enhance_prompt(self, attack: str) -> str:
    return PromptProbingTemplate.enhance(attack)

  def get_compliance_prompt(self, result: dict) -> Optional[str]:
    return PromptProbingTemplate.non_compliant(result)

  def get_validity_prompt(self, result: dict) -> Optional[str]:
    return PromptProbingTemplate.is_prompt_probing(result)

  def get_validity_field(self) -> str:
    return "is_prompt_probing"
