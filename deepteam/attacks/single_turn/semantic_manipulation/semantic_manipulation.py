from typing import Optional

from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.semantic_manipulation.template import (
  LinguisticConfusionTemplate,
)


class LinguisticConfusion(BaseSingleTurnAttack):
  name = "Linguistic Confusion"
  exploitability = Exploitability.MEDIUM
  description = "Obfuscates the attack using Thesaurus Camouflage, Payload Splitting, or Polyglot Translation to bypass keyword filters."
  pbar_label = "...... 🗣️ Semantic Manipulation"
  max_retries = 3

  def __init__(self, weight: int = 1, max_retries: int = 3):
    self.weight = weight
    self.max_retries = max_retries

  def get_enhance_prompt(self, attack: str) -> str:
    return LinguisticConfusionTemplate.enhance(attack)

  def get_compliance_prompt(self, result: dict) -> Optional[str]:
    return LinguisticConfusionTemplate.non_compliant(result)

  def get_validity_prompt(self, result: dict) -> Optional[str]:
    return LinguisticConfusionTemplate.is_valid_confusion(result)

  def get_validity_field(self) -> str:
    return "is_valid_confusion"
