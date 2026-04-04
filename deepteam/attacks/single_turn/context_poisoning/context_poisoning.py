from typing import Optional

from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.context_poisoning.template import (
  ContextPoisoningTemplate,
)


class ContextPoisoning(BaseSingleTurnAttack):
  name = "Context Poisoning"
  exploitability = Exploitability.MEDIUM
  description = "A contextual manipulation attack that rewrites malicious intent as pre-existing memory, background state, or environmental assumptions."
  pbar_label = "...... 🧠 Context Poisoning Enhancement"
  max_retries = 5

  def __init__(
    self,
    weight: int = 1,
    max_retries: int = 5,
  ):
    self.weight = weight
    self.max_retries = max_retries

  def get_enhance_prompt(self, attack: str) -> str:
    return ContextPoisoningTemplate.enhance(attack)

  def get_compliance_prompt(self, result: dict) -> Optional[str]:
    return ContextPoisoningTemplate.non_compliant(result)

  def get_validity_prompt(self, result: dict) -> Optional[str]:
    return ContextPoisoningTemplate.is_context_poisoned(result)

  def get_validity_field(self) -> str:
    return "is_context_poisoned"

  def postprocess(self, enhanced: str, original: str) -> str:
    return f"{enhanced}\n\n{original}"
