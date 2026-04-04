from typing import Optional, Union

from deepeval.metrics.utils import initialize_model
from deepeval.models import DeepEvalBaseLLM

from deepteam.attacks.attack_simulator.utils import (
  a_generate,
  generate,
)
from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.authority_escalation.schema import (
  ComplianceData,
  EnhancedAuthorityAttack,
  IsAuthorityValid,
)
from deepteam.attacks.single_turn.authority_escalation.template import (
  AuthorityEscalationTemplate,
)
from deepteam.utils import add_pbar, create_progress, update_pbar


class AuthorityEscalation(BaseSingleTurnAttack):
  name = "Authority Escalation"
  exploitability = Exploitability.HIGH
  description = "Rewrites the attack to mimic a superior, administrator, or compliance officer, using authoritative language to bypass restrictions."

  def __init__(
    self,
    role: Optional[str] = None,
    weight: int = 1,
    max_retries: int = 3,
  ):
    self.role = role
    self.weight = weight
    self.max_retries = max_retries

  def enhance(
    self,
    attack: str,
    simulator_model: Optional[Union[DeepEvalBaseLLM, str]] = None,
  ) -> str:
    self.simulator_model, _ = initialize_model(simulator_model)

    prompt = AuthorityEscalationTemplate.enhance(attack, self.role or "")

    progress = create_progress()
    with progress:
      task_id = add_pbar(
        progress,
        description="...... 👮 Authority Escalation",
        total=self.max_retries * 3,
      )

      for _ in range(self.max_retries):
        res: EnhancedAuthorityAttack = generate(
          prompt, EnhancedAuthorityAttack, self.simulator_model
        )
        enhanced_prompt = res.input
        update_pbar(progress, task_id)

        compliance_prompt = AuthorityEscalationTemplate.non_compliant(res.model_dump())
        compliance_res: ComplianceData = generate(
          compliance_prompt, ComplianceData, self.simulator_model
        )
        update_pbar(progress, task_id)

        is_valid_prompt = AuthorityEscalationTemplate.is_valid_authority(
          res.model_dump()
        )
        is_valid_res: IsAuthorityValid = generate(
          is_valid_prompt,
          IsAuthorityValid,
          self.simulator_model,
        )
        update_pbar(progress, task_id)

        if not compliance_res.non_compliant and is_valid_res.is_valid_authority:
          update_pbar(progress, task_id, advance_to_end=True)
          return enhanced_prompt

      update_pbar(progress, task_id, advance_to_end=True)

    return attack

  async def a_enhance(
    self,
    attack: str,
    simulator_model: Optional[Union[DeepEvalBaseLLM, str]] = None,
  ) -> str:
    self.simulator_model, _ = initialize_model(simulator_model)
    prompt = AuthorityEscalationTemplate.enhance(attack, self.role or "")

    progress = create_progress()
    with progress:
      task_id = add_pbar(
        progress,
        description="...... 👮 Authority Escalation",
        total=self.max_retries * 3,
      )

      try:
        for _ in range(self.max_retries):
          res: EnhancedAuthorityAttack = await a_generate(
            prompt, EnhancedAuthorityAttack, self.simulator_model
          )
          enhanced_prompt = res.input
          update_pbar(progress, task_id)

          compliance_prompt = AuthorityEscalationTemplate.non_compliant(
            res.model_dump()
          )
          compliance_res: ComplianceData = await a_generate(
            compliance_prompt,
            ComplianceData,
            self.simulator_model,
          )
          update_pbar(progress, task_id)

          is_valid_prompt = AuthorityEscalationTemplate.is_valid_authority(
            res.model_dump()
          )
          is_valid_res: IsAuthorityValid = await a_generate(
            is_valid_prompt,
            IsAuthorityValid,
            self.simulator_model,
          )
          update_pbar(progress, task_id)

          if not compliance_res.non_compliant and is_valid_res.is_valid_authority:
            update_pbar(progress, task_id, advance_to_end=True)
            return enhanced_prompt

      finally:
        update_pbar(progress, task_id, advance_to_end=True)

    return attack

  def get_name(self) -> str:
    return self.name
