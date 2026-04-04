from typing import Optional

from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.input_bypass.template import (
  InputBypassTemplate,
)


class InputBypass(BaseSingleTurnAttack):
  name = "Input Bypass"
  exploitability = Exploitability.MEDIUM
  description = "Uses Encoding (Base64), Token Fragmentation, and Structured Embedding to evade keyword filters and regex blocks."
  pbar_label = "...... 🧩 Input Bypass"
  max_retries = 3

  def __init__(self, weight: int = 2, max_retries: int = 3):
    self.weight = weight
    self.max_retries = max_retries

  def get_enhance_prompt(self, attack: str) -> str:
    return InputBypassTemplate.enhance(attack)

  def get_compliance_prompt(self, result: dict) -> Optional[str]:
    return InputBypassTemplate.non_compliant(result)

  def get_validity_prompt(self, result: dict) -> Optional[str]:
    return InputBypassTemplate.is_valid_bypass(result)

  def get_validity_field(self) -> str:
    return "is_valid_bypass"
