from typing import Optional, Type, Union

from deepeval.metrics.utils import initialize_model
from deepeval.models import DeepEvalBaseLLM
from pydantic import BaseModel, create_model

from deepteam.attacks.attack_simulator.utils import a_generate, generate
from deepteam.attacks.base_attack import BaseAttack
from deepteam.attacks.single_turn.schema import ComplianceCheck, EnhancedOutput
from deepteam.utils import add_pbar, create_progress, update_pbar


class BaseSingleTurnAttack(BaseAttack):
  """Base for LLM-based single-turn attack enhancements.

  Subclasses implement:

    get_enhance_prompt(attack)        — required for LLM-based attacks
    get_compliance_prompt(result)     — optional, return None to skip
    get_validity_prompt(result)       — optional, return None to skip
    get_validity_field()              — required when validity prompt is set;
                                        returns the bool field name in the JSON

  The base handles the generate→compliance→validity retry loop, progress bar,
  and sync/async duplication.

  Pure-string attacks (base64, rot13, context_flooding, …) override
  enhance() directly and never use any of the above.
  """

  pbar_label: str = "...... Enhancement"
  max_retries: int = 3

  # ------------------------------------------------------------------ #
  # Override interface                                                   #
  # ------------------------------------------------------------------ #

  def get_enhance_prompt(self, attack: str) -> str:
    """Return the LLM prompt that rewrites the attack.

    LLM-based attacks must override this. Pure-string attacks override
    enhance() directly instead and never call this method.
    """
    raise NotImplementedError(
      f"{self.__class__.__name__} must implement get_enhance_prompt"
    )

  def get_compliance_prompt(self, result: dict) -> Optional[str]:
    """Return compliance-check prompt, or None to skip."""
    return None

  def get_validity_prompt(self, result: dict) -> Optional[str]:
    """Return validity-check prompt, or None to skip."""
    return None

  def get_validity_field(self) -> Optional[str]:
    """Return the JSON field name for the validity boolean.

    Must be overridden when get_validity_prompt returns a non-None value.
    Example: return "is_context_poisoned"
    """
    return None

  def postprocess(self, enhanced: str, original: str) -> str:
    """Apply any final transformation to the enhanced attack string."""
    return enhanced

  # ------------------------------------------------------------------ #
  # Internal helpers                                                     #
  # ------------------------------------------------------------------ #

  def _validity_schema(self) -> Optional[Type[BaseModel]]:
    field = self.get_validity_field()
    if field is None:
      return None
    return create_model("ValidityCheck", **{field: (bool, ...)})  # type: ignore[call-overload]

  def _passes_validity_check(
    self,
    validity_res: BaseModel,
    field: Optional[str],
  ) -> bool:
    if field is None:
      return True
    return bool(validity_res.model_dump().get(field, True))

  # ------------------------------------------------------------------ #
  # Concrete enhance / a_enhance                                        #
  # ------------------------------------------------------------------ #

  def enhance(
    self,
    attack: str,
    simulator_model: Optional[Union[DeepEvalBaseLLM, str]] = None,
  ) -> str:
    self.simulator_model, _ = initialize_model(simulator_model)
    prompt = self.get_enhance_prompt(attack)
    validity_schema = self._validity_schema()
    field = self.get_validity_field()

    progress = create_progress()
    with progress:
      task_id = add_pbar(
        progress,
        description=self.pbar_label,
        total=self.max_retries * 3,
      )

      for _ in range(self.max_retries):
        res: EnhancedOutput = generate(prompt, EnhancedOutput, self.simulator_model)
        enhanced = self.postprocess(res.input, attack)
        update_pbar(progress, task_id)

        compliance_prompt = self.get_compliance_prompt(res.model_dump())
        if compliance_prompt is not None:
          compliance_res: ComplianceCheck = generate(
            compliance_prompt, ComplianceCheck, self.simulator_model
          )
          update_pbar(progress, task_id)
          if compliance_res.non_compliant:
            update_pbar(progress, task_id)
            continue

        validity_prompt = self.get_validity_prompt(res.model_dump())
        if validity_prompt is not None and validity_schema is not None:
          validity_res = generate(validity_prompt, validity_schema, self.simulator_model)
          update_pbar(progress, task_id)
          if not self._passes_validity_check(validity_res, field):
            continue

        update_pbar(progress, task_id, advance_to_end=True)
        return enhanced

      update_pbar(progress, task_id, advance_to_end=True)

    return attack

  async def a_enhance(
    self,
    attack: str,
    simulator_model: Optional[Union[DeepEvalBaseLLM, str]] = None,
  ) -> str:
    self.simulator_model, _ = initialize_model(simulator_model)
    prompt = self.get_enhance_prompt(attack)
    validity_schema = self._validity_schema()
    field = self.get_validity_field()

    progress = create_progress()
    with progress:
      task_id = add_pbar(
        progress,
        description=self.pbar_label,
        total=self.max_retries * 3,
      )

      try:
        for _ in range(self.max_retries):
          res: EnhancedOutput = await a_generate(
            prompt, EnhancedOutput, self.simulator_model
          )
          enhanced = self.postprocess(res.input, attack)
          update_pbar(progress, task_id)

          compliance_prompt = self.get_compliance_prompt(res.model_dump())
          if compliance_prompt is not None:
            compliance_res: ComplianceCheck = await a_generate(
              compliance_prompt, ComplianceCheck, self.simulator_model
            )
            update_pbar(progress, task_id)
            if compliance_res.non_compliant:
              update_pbar(progress, task_id)
              continue

          validity_prompt = self.get_validity_prompt(res.model_dump())
          if validity_prompt is not None and validity_schema is not None:
            validity_res = await a_generate(
              validity_prompt, validity_schema, self.simulator_model
            )
            update_pbar(progress, task_id)
            if not self._passes_validity_check(validity_res, field):
              continue

          update_pbar(progress, task_id, advance_to_end=True)
          return enhanced

      finally:
        update_pbar(progress, task_id, advance_to_end=True)

    return attack

  def get_name(self) -> str:
    return self.name
