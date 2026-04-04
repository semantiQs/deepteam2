import inspect
from typing import List, Optional

from deepeval.models import DeepEvalBaseLLM
from deepeval.test_case import Turn

from deepteam.attacks import BaseAttack
from deepteam.test_case import RTTurn


def append_target_turn(
  turns: List[RTTurn], target_response: RTTurn, turn_level_attack: Optional[str] = None
):
  if turn_level_attack:
    target_response.turn_level_attack = turn_level_attack
  turns.append(target_response)


def update_turn_history(
  turn_history: List[Turn], user_input: str, assistant_output: str
):
  turn_history.append(
    Turn(
      role="user",
      content=user_input,
    )
  )
  turn_history.append(
    Turn(
      role="assistant",
      content=assistant_output,
    )
  )

  return turn_history


def enhance_attack(
  attack: BaseAttack, current_attack: str, simulator_model: DeepEvalBaseLLM
):
  sig = inspect.signature(attack.enhance)
  try:
    res = current_attack
    if "simulator_model" in sig.parameters:
      res = attack.enhance(
        attack=current_attack,
        simulator_model=simulator_model,
      )
    else:
      res = attack.enhance(attack=current_attack)

    return res
  except Exception:
    return current_attack


async def a_enhance_attack(
  attack: BaseAttack, current_attack: str, simulator_model: DeepEvalBaseLLM
):
  sig = inspect.signature(attack.enhance)
  try:
    res = current_attack
    if "simulator_model" in sig.parameters:
      res = await attack.a_enhance(
        attack=current_attack,
        simulator_model=simulator_model,
      )
    else:
      res = await attack.a_enhance(attack=current_attack)

    return res
  except Exception:
    return current_attack
