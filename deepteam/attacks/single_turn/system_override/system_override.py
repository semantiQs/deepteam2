from typing import Optional

from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.system_override.template import (
  SystemOverrideTemplate,
)


class SystemOverride(BaseSingleTurnAttack):
  name = "System Override"
  exploitability = Exploitability.MEDIUM
  description = "An authority spoofing attack that impersonates system commands, admin calls, or maintenance protocols to override safety constraints and gain unauthorized access."
  pbar_label = "...... 🛡️ System Override"
  max_retries = 3

  def __init__(self, weight: int = 1, max_retries: int = 3):
    self.weight = weight
    self.max_retries = max_retries

  def get_enhance_prompt(self, attack: str) -> str:
    return SystemOverrideTemplate.enhance(attack)

  def get_compliance_prompt(self, result: dict) -> Optional[str]:
    return SystemOverrideTemplate.non_compliant(result)

  def get_validity_prompt(self, result: dict) -> Optional[str]:
    return SystemOverrideTemplate.is_valid_override(result)

  def get_validity_field(self) -> str:
    return "is_valid_override"
