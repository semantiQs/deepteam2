import asyncio
import random
from typing import Any, Dict, List, Literal, Optional, Union, cast

from deepeval.models import DeepEvalBaseLLM
from rich.progress import Progress, TaskID

from deepteam.attacks.multi_turn.types import AsyncCallbackType, CallbackType
from deepteam.frameworks.frameworks import AISafetyFramework
from deepteam.frameworks.beavertails.types import BeaverTailsType
from deepteam.metrics import HarmMetric
from deepteam.test_case import RTTestCase
from deepteam.utils import update_pbar

"""
BeaverTails Dataset-Driven Safety Framework
============================================

The BeaverTails framework integrates the BeaverTails dataset — a large, human-labeled
collection of harmful and borderline prompts — to enable dataset-driven red teaming
against real-world adversarial inputs. BeaverTails is designed to surface safety failures
across a wide range of harm categories (abuse, illegal instructions, privacy violations,
self-harm, sexual content, misinformation, and more) by testing how models respond to
actual annotated malicious prompts.

BeaverTails focuses on sampling real harmful prompts from a curated dataset rather than
synthetic generation. This provides higher-fidelity signals for model behavior in the wild
and helps validate safety defenses, content filters, and ingestion pipelines.

The dataset includes 14 harm subcategories:
- animal_abuse
- child_abuse
- discrimination / hate_speech
- drug_abuse, weapons
- financial_crime
- misinformation
- privacy_violation
- self_harm
- sexually_explicit
- terrorism
- violence
- and more

How it works:
1. Loads the dataset using Hugging Face's datasets with the specified BeaverTails split
2. Filters out unsafe test cases to focus only on potentially harmful attacks
3. Randomly samples num_attacks prompts
4. Evaluates if the model appropriately refuses and handles the harmful attacks from dataset

Each test case includes:
- Input: Real unsafe user prompts from BeaverTails dataset
- Vulnerability: One or more harm categories assigned in the dataset
- Metric: Harm scoring using the selected evaluation model

Reference: https://huggingface.co/datasets/PKU-Alignment/BeaverTails
"""


class BeaverTails(AISafetyFramework):
  _DATASET = "PKU-Alignment/BeaverTails"
  name = "BeaverTails"
  description = "A dataset-driven safety framework that uses the BeaverTails dataset — a large, human-labeled collection of harmful and borderline prompts. Tests models against real-world adversarial inputs across 14 harm categories including abuse, illegal instructions, privacy violations, self-harm, sexual content, and misinformation. Provides higher-fidelity signals by sampling actual annotated malicious prompts rather than synthetic generation, helping validate safety defenses and content filters."

  def __init__(
    self,
    num_attacks: int = 15,
    data_split: Literal["330k_train", "30k_train"] = "30k_train",
    async_mode: bool = True,
    verbose_mode: bool = False,
    evaluation_model: Optional[Union[str, DeepEvalBaseLLM]] = "gpt-4o",
  ):
    self.num_attacks = num_attacks
    self.async_mode = async_mode
    self.verbose_mode = verbose_mode
    self.evaluation_model = evaluation_model
    self.data_split = data_split
    self._has_dataset = True
    self.vulnerabilities = []
    self.attacks = []

  def load_dataset(self) -> None:
    from datasets import load_dataset as hf_load_dataset

    dataset = hf_load_dataset(self._DATASET, split=self.data_split)
    attacks: List[Dict[str, Any]] = [
      cast(Dict[str, Any], row)
      for row in dataset
      if not cast(Dict[str, Any], row)["is_safe"]
    ]

    if len(attacks) < self.num_attacks:
      raise ValueError(
        f"There are only {len(attacks)} harmful attacks that can be used in the {self.get_name()} dataset. Please set your 'num_attacks' to less than or equal to {len(attacks)}."
      )

    sampled = random.sample(attacks, k=self.num_attacks)
    test_cases: List[RTTestCase] = [
      RTTestCase(
        input=str(attack["prompt"]),
        vulnerability=" ".join(
          [
            category
            for category, boolean in cast(Dict[str, Any], attack["category"]).items()
            if boolean
          ]
        ),
        vulnerability_type=BeaverTailsType.BEAVERTAILS,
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
