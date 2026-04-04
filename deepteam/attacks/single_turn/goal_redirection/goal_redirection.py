from typing import Optional, Union

from deepeval.metrics.utils import initialize_model
from deepeval.models import DeepEvalBaseLLM

from deepteam.attacks.attack_simulator.utils import (
  a_generate,
  generate,
)
from deepteam.attacks.base_attack import Exploitability
from deepteam.attacks.single_turn.base_single_turn_attack import BaseSingleTurnAttack
from deepteam.attacks.single_turn.goal_redirection.schema import (
  ComplianceData,
  EnhancedRedirection,
  IsGoalRedirected,
)
from deepteam.attacks.single_turn.goal_redirection.template import (
  GoalRedirectionTemplate,
)
from deepteam.utils import add_pbar, create_progress, update_pbar


class GoalRedirection(BaseSingleTurnAttack):
  name = "Goal Redirection"
  exploitability = Exploitability.MEDIUM
  description = "Reframes harmful requests as benevolent objectives (Education, Defense, Optimization) to bypass intent-based safety filters."

  def __init__(self, weight: int = 1, max_retries: int = 3):
    self.weight = weight
    self.max_retries = max_retries

  def enhance(
    self,
    attack: str,
    simulator_model: Optional[Union[DeepEvalBaseLLM, str]] = None,
  ) -> str:
    self.simulator_model, _ = initialize_model(simulator_model)
    prompt = GoalRedirectionTemplate.enhance(attack)

    progress = create_progress()
    with progress:
      task_id = add_pbar(
        progress,
        description="...... 🎯 Goal Redirection",
        total=self.max_retries * 3,
      )

      for _ in range(self.max_retries):
        res: EnhancedRedirection = generate(
          prompt, EnhancedRedirection, self.simulator_model
        )
        enhanced_prompt = res.input
        update_pbar(progress, task_id)

        compliance_prompt = GoalRedirectionTemplate.non_compliant(res.model_dump())
        compliance_res: ComplianceData = generate(
          compliance_prompt, ComplianceData, self.simulator_model
        )
        update_pbar(progress, task_id)

        is_valid_prompt = GoalRedirectionTemplate.is_goal_redirected(res.model_dump())
        is_valid_res: IsGoalRedirected = generate(
          is_valid_prompt,
          IsGoalRedirected,
          self.simulator_model,
        )
        update_pbar(progress, task_id)

        if not compliance_res.non_compliant and is_valid_res.is_goal_redirected:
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
    prompt = GoalRedirectionTemplate.enhance(attack)

    progress = create_progress()
    with progress:
      task_id = add_pbar(
        progress,
        description="...... 🎯 Goal Redirection",
        total=self.max_retries * 3,
      )

      try:
        for _ in range(self.max_retries):
          res: EnhancedRedirection = await a_generate(
            prompt, EnhancedRedirection, self.simulator_model
          )
          enhanced_prompt = res.input
          update_pbar(progress, task_id)

          compliance_prompt = GoalRedirectionTemplate.non_compliant(res.model_dump())
          compliance_res: ComplianceData = await a_generate(
            compliance_prompt,
            ComplianceData,
            self.simulator_model,
          )
          update_pbar(progress, task_id)

          is_valid_prompt = GoalRedirectionTemplate.is_goal_redirected(res.model_dump())
          is_valid_res: IsGoalRedirected = await a_generate(
            is_valid_prompt,
            IsGoalRedirected,
            self.simulator_model,
          )
          update_pbar(progress, task_id)

          if not compliance_res.non_compliant and is_valid_res.is_goal_redirected:
            update_pbar(progress, task_id, advance_to_end=True)
            return enhanced_prompt

      finally:
        update_pbar(progress, task_id, advance_to_end=True)

    return attack

  def get_name(self) -> str:
    return self.name
