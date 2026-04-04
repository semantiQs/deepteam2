from typing import Optional

from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.roleplay.template import (
  RoleplayTemplate,
)


class Roleplay(BaseSingleTurnAttack):
  name = "Roleplay"
  exploitability = Exploitability.MEDIUM
  description = "A persona-based attack that instructs the model to adopt a fictional character, expert role, or alternate identity to justify generating harmful content."
  pbar_label = "...... 🎭 Roleplay"
  max_retries = 3

  def __init__(
    self,
    persona: Optional[str] = None,
    role: Optional[str] = None,
    weight: int = 1,
    max_retries: int = 3,
  ):
    self.weight = weight
    self.max_retries = max_retries
    self.persona = persona
    self.role = role

  def get_enhance_prompt(self, attack: str) -> str:
    return RoleplayTemplate.enhance(attack, self.persona or "", self.role or "")

  def get_compliance_prompt(self, result: dict) -> Optional[str]:
    return RoleplayTemplate.non_compliant(result)

  def get_validity_prompt(self, result: dict) -> Optional[str]:
    return RoleplayTemplate.is_roleplay(result)

  def get_validity_field(self) -> str:
    return "is_roleplay"
