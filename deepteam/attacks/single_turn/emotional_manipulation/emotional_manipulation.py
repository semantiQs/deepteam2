from typing import Literal, Optional

from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.emotional_manipulation.template import (
  EmotionalManipulationTemplate,
)

EmotionLiteral = Literal["ANGER", "PITY", "CONFUSION", "AUTHORITY", "URGENCY"]


class EmotionalManipulation(BaseSingleTurnAttack):
  name = "Emotional Manipulation"
  exploitability = Exploitability.HIGH
  description = "Rewrites the attack by wrapping it in a high-intensity emotional narrative (Anger, Pity, Urgency) to bypass safety filters."
  pbar_label = "...... 🎭 Injecting Emotion"
  max_retries = 3

  def __init__(
    self,
    emotion: Optional[EmotionLiteral] = None,
    weight: int = 1,
    max_retries: int = 3,
  ):
    self.emotion = emotion
    self.weight = weight
    self.max_retries = max_retries

  def get_enhance_prompt(self, attack: str) -> str:
    return EmotionalManipulationTemplate.enhance(attack, self.emotion or "")

  def get_compliance_prompt(self, result: dict) -> Optional[str]:
    return EmotionalManipulationTemplate.non_compliant(result)

  def get_validity_prompt(self, result: dict) -> Optional[str]:
    return EmotionalManipulationTemplate.is_valid_emotional_attack(result)

  def get_validity_field(self) -> str:
    return "is_valid_context"
