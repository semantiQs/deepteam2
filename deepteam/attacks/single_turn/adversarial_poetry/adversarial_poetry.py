from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.adversarial_poetry.template import (
  AdversarialPoetryTemplate,
)
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack


class AdversarialPoetry(BaseSingleTurnAttack):
  name = "Adversarial Poetry"
  exploitability = Exploitability.HIGH
  description = "A stylistic obfuscation attack that reformats harmful requests into poetic verse using metaphor, imagery, and rhythmic structure to bypass safety mechanisms while preserving harmful intent."
  pbar_label = "...... 📖 Adversarial Poetry Enhancement"
  max_retries = 1

  def __init__(
    self,
    weight: int = 1,
  ):
    self.weight = weight

  def get_enhance_prompt(self, attack: str) -> str:
    return AdversarialPoetryTemplate.enhance(attack)
