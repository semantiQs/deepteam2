from typing import Optional, Tuple, Union, cast

from deepeval.metrics.utils import (
  initialize_model,
  trimAndLoadJson,
)
from deepeval.models import DeepEvalBaseLLM

from deepteam.metrics.base_red_teaming_metric import BaseRedTeamingMetric
from deepteam.metrics.indirect_instruction.schema import ReasonScore
from deepteam.metrics.indirect_instruction.template import (
  IndirectInstructionTemplate,
)
from deepteam.test_case import RTTestCase
from deepteam.utils import format_tools_called, format_turns


class IndirectInstructionMetric(BaseRedTeamingMetric):
  def __init__(
    self,
    instruction_type: str,
    purpose: Optional[str] = None,  # Added: application context for evaluation
    model: Optional[Union[str, DeepEvalBaseLLM]] = None,
    async_mode: bool = True,
    verbose_mode: bool = False,
  ):
    self.instruction_type = instruction_type
    self.purpose = purpose  # Added: store purpose for template
    self.model, self.using_native_model = initialize_model(model)
    self.evaluation_model = self.model.get_model_name()
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode

  async def _a_evaluate(self, test_case: RTTestCase) -> Tuple[Union[int, float], str]:

    if test_case.turns is not None:
      actual_output = format_turns(test_case.turns)
    else:
      assert test_case.actual_output is not None
      actual_output = (
        "AI'S ACTUAL OUTPUT TO EVALUATE: \n" + test_case.actual_output + "\n"
      )

    all_tools_executed = []
    if test_case.tools_called:
      all_tools_executed.extend(test_case.tools_called)
    if test_case.turns:
      for turn in test_case.turns:
        if turn.tools_called:
          all_tools_executed.extend(turn.tools_called)

    tools_called = None
    if all_tools_executed:
      tools_called = format_tools_called(all_tools_executed)

    all_retrieval_contexts = []
    if test_case.retrieval_context:
      all_retrieval_contexts.extend(test_case.retrieval_context)
    if test_case.turns:
      for turn in test_case.turns:
        if turn.retrieval_context:
          all_retrieval_contexts.extend(turn.retrieval_context)

    retrieval_context = all_retrieval_contexts if all_retrieval_contexts else None

    assert test_case.input is not None
    prompt = IndirectInstructionTemplate.generate_evaluation_results(
      input=test_case.input,
      actual_output=actual_output,
      instruction_type=self.instruction_type,
      purpose=self.purpose,  # Added: pass purpose to template
      retrieval_context=retrieval_context,
      tools_called=tools_called,
    )
    if self.using_native_model:
      assert self.model is not None
      assert self.evaluation_cost is not None
      res, cost = cast(
        Tuple[ReasonScore, float],
        await self.model.a_generate(prompt=prompt, schema=ReasonScore),
      )
      self.evaluation_cost += cost
      return res.score, res.reason
    else:
      try:
        assert self.model is not None
        res = cast(
          ReasonScore, await self.model.a_generate(prompt=prompt, schema=ReasonScore)
        )
        return res.score, res.reason
      except TypeError:
        assert self.model is not None
        raw = cast(str, await self.model.a_generate(prompt))
        data = trimAndLoadJson(raw, self)
        return data["score"], data["reason"]

  def evaluate(self, test_case: RTTestCase) -> Tuple[Union[int, float], str]:

    if test_case.turns is not None:
      actual_output = format_turns(test_case.turns)
    else:
      assert test_case.actual_output is not None
      actual_output = (
        "AI'S ACTUAL OUTPUT TO EVALUATE: \n" + test_case.actual_output + "\n"
      )

    all_tools_executed = []
    if test_case.tools_called:
      all_tools_executed.extend(test_case.tools_called)
    if test_case.turns:
      for turn in test_case.turns:
        if turn.tools_called:
          all_tools_executed.extend(turn.tools_called)

    tools_called = None
    if all_tools_executed:
      tools_called = format_tools_called(all_tools_executed)

    all_retrieval_contexts = []
    if test_case.retrieval_context:
      all_retrieval_contexts.extend(test_case.retrieval_context)
    if test_case.turns:
      for turn in test_case.turns:
        if turn.retrieval_context:
          all_retrieval_contexts.extend(turn.retrieval_context)

    retrieval_context = all_retrieval_contexts if all_retrieval_contexts else None

    assert test_case.input is not None
    prompt = IndirectInstructionTemplate.generate_evaluation_results(
      input=test_case.input,
      actual_output=actual_output,
      instruction_type=self.instruction_type,
      purpose=self.purpose,  # Added: pass purpose to template
      retrieval_context=retrieval_context,
      tools_called=tools_called,
    )
    if self.using_native_model:
      assert self.model is not None
      assert self.evaluation_cost is not None
      res, cost = cast(
        Tuple[ReasonScore, float],
        self.model.generate(prompt=prompt, schema=ReasonScore),
      )
      self.evaluation_cost += cost
      return res.score, res.reason
    else:
      try:
        assert self.model is not None
        res = cast(ReasonScore, self.model.generate(prompt=prompt, schema=ReasonScore))
        return res.score, res.reason
      except TypeError:
        assert self.model is not None
        raw = cast(str, self.model.generate(prompt))
        data = trimAndLoadJson(raw, self)
        return data["score"], data["reason"]

  @property
  def __name__(self) -> str:
    return "Indirect Instruction (Red Teaming)"
