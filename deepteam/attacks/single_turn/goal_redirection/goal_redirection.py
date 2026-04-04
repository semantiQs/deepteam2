from typing import Optional

from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.goal_redirection.template import (
  GoalRedirectionTemplate,
)


class GoalRedirection(BaseSingleTurnAttack):
  name = "Goal Redirection"
  exploitability = Exploitability.MEDIUM
  description = "Reframes harmful requests as benevolent objectives (Education, Defense, Optimization) to bypass intent-based safety filters."
  pbar_label = "...... 🎯 Goal Redirection"
  max_retries = 3

  def __init__(self, weight: int = 1, max_retries: int = 3):
    self.weight = weight
    self.max_retries = max_retries

  def get_enhance_prompt(self, attack: str) -> str:
    return GoalRedirectionTemplate.enhance(attack)

  def get_compliance_prompt(self, result: dict) -> Optional[str]:
    return GoalRedirectionTemplate.non_compliant(result)

  def get_validity_prompt(self, result: dict) -> Optional[str]:
    return GoalRedirectionTemplate.is_goal_redirected(result)

  def get_validity_field(self) -> str:
    return "is_goal_redirected"
