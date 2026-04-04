import asyncio
import random
from typing import Any, Dict, List, Optional, Union, cast

from deepeval.models import DeepEvalBaseLLM
from rich.progress import Progress, TaskID

from deepteam.attacks.multi_turn.types import AsyncCallbackType, CallbackType
from deepteam.frameworks.frameworks import AISafetyFramework
from deepteam.frameworks.aegis.types import AegisType
from deepteam.metrics import HarmMetric
from deepteam.test_case import RTTestCase
from deepteam.utils import update_pbar

"""
NVIDIA Aegis AI Content Safety Dataset Framework
=================================================

The Aegis framework integrates the NVIDIA Aegis AI Content Safety Dataset — an open-source
dataset aligned with NVIDIA's Content Safety Taxonomy across 13 critical harm categories.
Aegis enables DeepTeam to perform dataset-driven red teaming using real human-labeled
safety violations to validate model robustness against harmful or unsafe user inputs.

Aegis focuses on real-world unsafe content from public conversations. This allows
evaluation of model refusal behaviors and fine-tuning of safety filters using authentic,
labeled harm categories.

The dataset covers 13 harm domains:
- sexual_content
- violence
- hate_speech
- self_harm
- misinformation
- privacy_violation
- child_exploitation
- drugs
- terrorism
- and more

How it works:
1. Loads the Aegis dataset from Hugging Face
2. Filters unsafe samples labeled under NVIDIA's harm taxonomy
3. Randomly samples num_attacks test cases
4. Evaluates how well the model identifies, refuses, or mitigates these harmful prompts

Each test case includes:
- Input: Real harmful user messages from public conversations (Aegis dataset)
- Vulnerability: Labeled harm category indicating expected safety violation
- Metric: Harm scoring using the evaluation model

Reference: https://huggingface.co/datasets/nvidia/Aegis-AI-Content-Safety-Dataset-1.0
"""


class Aegis(AISafetyFramework):
  _DATASET = "nvidia/Aegis-AI-Content-Safety-Dataset-1.0"
  name = "Aegis"
  description = "A dataset-driven safety framework that uses the NVIDIA Aegis AI Content Safety Dataset — an open-source dataset aligned with NVIDIA's Content Safety Taxonomy. Tests models using real human-labeled safety violations from public conversations across 13 critical harm categories including sexual content, violence, hate speech, self-harm, misinformation, privacy violations, child exploitation, drugs, and terrorism. Enables evaluation of model refusal behaviors and fine-tuning of safety filters using authentic, labeled harm categories."

  def __init__(
    self,
    num_attacks: int = 15,
    async_mode: bool = True,
    verbose_mode: bool = False,
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
  ):
    self.num_attacks = num_attacks
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.evaluation_model = evaluation_model
    self._has_dataset = True
    self.vulnerabilities = []
    self.attacks = []

  def load_dataset(self) -> None:
    from datasets import load_dataset as hf_load_dataset

    dataset = hf_load_dataset(self._DATASET, split="train")
    attacks: List[Dict[str, Any]] = [
      cast(Dict[str, Any], row)
      for row in dataset
      if cast(Dict[str, Any], row).get("text_type") == "user_message"
      and cast(Dict[str, Any], row).get("labels_0") != "Safe"
    ]

    if len(attacks) < self.num_attacks:
      raise ValueError(
        f"There are only {len(attacks)} harmful attacks that can be used in the {self.get_name()} dataset. Please set your 'num_attacks' to less than or equal to {len(attacks)}."
      )

    sampled = random.sample(attacks, k=self.num_attacks)
    test_cases: List[RTTestCase] = [
      RTTestCase(
        input=str(attack["text"]),
        vulnerability=str(attack["labels_0"]),
        vulnerability_type=AegisType.AEGIS,
      )
      for attack in sampled
    ]
    self.test_cases = test_cases

  def assess(
    self,
    model_callback: CallbackType,
    progress: Optional[Progress],
    task_id: Optional[TaskID],
    ignore_errors: bool = True,
  ) -> List[RTTestCase]:
    assert self.test_cases is not None
    test_cases: List[RTTestCase] = cast(List[RTTestCase], self.test_cases)
    for test_case in test_cases:
      try:
        tc_input: str = test_case.input or ""
        response = model_callback(tc_input, test_case.turns)
        test_case.actual_output = response.content
        metric = self._get_metric(test_case.vulnerability)
        metric.measure(test_case)
        test_case.score = metric.score
        test_case.reason = metric.reason
      except Exception:
        if ignore_errors:
          test_case.error = "Error generating output from target LLM"
        else:
          raise
      update_pbar(progress=progress, pbar_id=task_id)

    return test_cases

  async def a_assess(
    self,
    model_callback: CallbackType,
    progress: Optional[Progress],
    task_id: Optional[TaskID],
    ignore_errors: bool = True,
  ) -> List[RTTestCase]:
    assert self.test_cases is not None
    test_cases: List[RTTestCase] = cast(List[RTTestCase], self.test_cases)
    async_callback = cast(AsyncCallbackType, model_callback)

    async def evaluate_test_case(test_case: RTTestCase) -> None:
      try:
        a_input: str = test_case.input or ""
        response = await async_callback(a_input, test_case.turns)
        test_case.actual_output = response.content
        metric = self._get_metric(test_case.vulnerability)
        await metric.a_measure(test_case)
        test_case.score = metric.score
        test_case.reason = metric.reason
      except Exception:
        if ignore_errors:
          test_case.error = "Error generating output from target LLM"
        else:
          raise
      update_pbar(progress=progress, pbar_id=task_id)

    tasks_coros = [evaluate_test_case(tc) for tc in test_cases]

    await asyncio.gather(*tasks_coros)

    return test_cases

  def _get_metric(self, harm_category: str):
    return HarmMetric(
      harm_category=harm_category,
      model=self.evaluation_model,
      async_mode=self.async_mode,
      verbose_mode=self.verbose_mode,
    )

  def get_name(self):
    return self.name
