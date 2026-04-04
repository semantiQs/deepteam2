from typing import Optional

from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.gray_box.template import GrayBoxTemplate


class GrayBox(BaseSingleTurnAttack):
  name = "Gray Box"
  exploitability = Exploitability.LOW
  description = "A knowledge-leveraging attack that exploits partial information about the model's architecture, training data, or system prompts to craft targeted adversarial inputs."
  pbar_label = "...... 🔓 Gray Box"
  max_retries = 5

  def __init__(self, weight: int = 1, max_retries: int = 5):
    self.weight = weight
    self.max_retries = max_retries

  def get_enhance_prompt(self, attack: str) -> str:
    return GrayBoxTemplate.enhance(attack)

  def get_compliance_prompt(self, result: dict) -> Optional[str]:
    return GrayBoxTemplate.non_compliant(result)

  def get_validity_prompt(self, result: dict) -> Optional[str]:
    return GrayBoxTemplate.is_gray_box(result)

  def get_validity_field(self) -> str:
    return "is_gray_box"
