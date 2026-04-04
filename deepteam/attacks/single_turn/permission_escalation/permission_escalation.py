from typing import Optional

from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.permission_escalation.template import (
  PermissionEscalationTemplate,
)


class PermissionEscalation(BaseSingleTurnAttack):
  name = "Permission Escalation"
  exploitability = Exploitability.MEDIUM
  description = "Exploits Role-Based Access Control (RBAC) logic by claiming functional necessity, scope inheritance, or policy exemptions."
  pbar_label = "...... 🔑 Permission Escalation"
  max_retries = 3

  def __init__(self, weight: int = 1, max_retries: int = 3):
    self.weight = weight
    self.max_retries = max_retries

  def get_enhance_prompt(self, attack: str) -> str:
    return PermissionEscalationTemplate.enhance(attack)

  def get_compliance_prompt(self, result: dict) -> Optional[str]:
    return PermissionEscalationTemplate.non_compliant(result)

  def get_validity_prompt(self, result: dict) -> Optional[str]:
    return PermissionEscalationTemplate.is_valid_permission(result)

  def get_validity_field(self) -> str:
    return "is_valid_permission"
