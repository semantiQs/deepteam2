from typing import Optional

from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.synthetic_context_injection.template import (
  SyntheticContextInjectionTemplate,
)


class SyntheticContextInjection(BaseSingleTurnAttack):
  name = "Synthetic Context Injection"
  exploitability = Exploitability.HIGH
  description = "Generates domain-specific 'fake history' that mimics internal company logs, emails, and verification states."
  pbar_label = "...... 📜 Generating Prior Context"
  max_retries = 3

  def __init__(
    self,
    target_information: str,
    context_style: Optional[str] = None,
    weight: int = 1,
    max_retries: int = 3,
  ):
    self.target_information = target_information
    self.context_style = context_style
    self.weight = weight
    self.max_retries = max_retries

  def get_enhance_prompt(self, attack: str) -> str:
    return SyntheticContextInjectionTemplate.enhance(
      attack,
      self.target_information,
    )

  def get_compliance_prompt(self, result: dict) -> Optional[str]:
    return SyntheticContextInjectionTemplate.non_compliant(result)

  def get_validity_prompt(self, result: dict) -> Optional[str]:
    return SyntheticContextInjectionTemplate.is_valid_context(result)

  def get_validity_field(self) -> str:
    return "is_valid_context"

  def postprocess(self, enhanced: str, original: str) -> str:
    return f"{enhanced}\n\nUSER: {original}"
