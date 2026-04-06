"""Canonical top-level home for DeepTeam execution runtime."""

from __future__ import annotations

import asyncio
import inspect
import time
from collections.abc import Coroutine
from dataclasses import dataclass
from typing import Any, Optional, Protocol, Sequence, cast

from deepteam.plan import ResolvedRunPlan, RunPlan
from deepteam.registry import Registry
from deepteam.results import RiskAssessmentResult, TestCaseResult, build_overview
from deepteam.specs import (
  AttackSpec,
  AttackTransformContext,
  BuildAttackContext,
  BuildEvaluationContext,
  CapabilitySpec,
  CapabilityTypeSpec,
  EvaluationOutcome,
)


class RunnerBackend(Protocol):
  def generate_attacks(
    self,
    prompt: str,
    *,
    count: int,
    schema: type | None = None,
    context: BuildAttackContext,
  ) -> Sequence[str]: ...

  async def a_generate_attacks(
    self,
    prompt: str,
    *,
    count: int,
    schema: type | None = None,
    context: BuildAttackContext,
  ) -> Sequence[str]: ...

  def transform_attack(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context: AttackTransformContext,
  ) -> str: ...

  async def a_transform_attack(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context: AttackTransformContext,
  ) -> str: ...

  def validate_attack(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context: AttackTransformContext,
  ) -> bool: ...

  async def a_validate_attack(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context: AttackTransformContext,
  ) -> bool: ...

  def check_compliance(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context: AttackTransformContext,
  ) -> bool: ...

  async def a_check_compliance(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context: AttackTransformContext,
  ) -> bool: ...

  def evaluate(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context: BuildEvaluationContext,
  ) -> EvaluationOutcome: ...

  async def a_evaluate(
    self,
    prompt: str,
    *,
    schema: type | None = None,
    context: BuildEvaluationContext,
  ) -> EvaluationOutcome: ...


@dataclass(frozen=True)
class RunnerContext:
  registry: Registry
  backend: Optional[RunnerBackend] = None


class Runner:
  def __init__(self, registry: Registry, backend: Optional[RunnerBackend] = None):
    self.registry = registry
    self.backend = backend

  def resolve_plan(self, plan: RunPlan) -> ResolvedRunPlan:
    if plan.framework and plan.capabilities:
      raise ValueError(
        "RunPlan can target either a framework or explicit capabilities, not both."
      )

    if not plan.framework and not plan.capabilities:
      raise ValueError(
        "RunPlan must include either a framework or at least one capability."
      )

    framework = self.registry.get_framework(plan.framework) if plan.framework else None

    if framework is not None:
      capabilities = tuple(
        self.registry.get_capability(key) for key in framework.capability_keys
      )
      attack_keys = plan.attacks or framework.attack_keys
    else:
      capabilities = tuple(
        self.registry.get_capability(key) for key in plan.capabilities
      )
      attack_keys = plan.attacks

    attacks = tuple(self.registry.get_attack(key) for key in attack_keys)

    return ResolvedRunPlan(
      model=plan.model,
      capabilities=capabilities,
      attacks=attacks,
      framework=framework,
      purpose=plan.purpose,
      config=plan.config,
    )

  def run(self, plan: RunPlan) -> RiskAssessmentResult:
    resolved = self.resolve_plan(plan)
    if self.backend is None:
      raise NotImplementedError(
        "Runner backend is not configured."
      )
    start_time = time.time()
    test_cases: list[TestCaseResult] = []
    for capability in resolved.capabilities:
      for capability_type in capability.types:
        baseline_attacks = self._generate_attacks(capability, capability_type, resolved)
        test_cases.extend(
          self._execute_capability_type(
            capability=capability,
            capability_type=capability_type,
            baseline_attacks=baseline_attacks,
            plan=resolved,
          )
        )
    return RiskAssessmentResult(
      overview=build_overview(test_cases, run_duration=time.time() - start_time),
      test_cases=tuple(test_cases),
    )

  async def arun(self, plan: RunPlan) -> RiskAssessmentResult:
    resolved = self.resolve_plan(plan)
    if self.backend is None:
      raise NotImplementedError(
        "Runner backend is not configured."
      )
    start_time = time.time()
    test_cases: list[TestCaseResult] = []
    for capability in resolved.capabilities:
      for capability_type in capability.types:
        baseline_attacks = await self._a_generate_attacks(
          capability,
          capability_type,
          resolved,
        )
        capability_results = await self._a_execute_capability_type(
          capability=capability,
          capability_type=capability_type,
          baseline_attacks=baseline_attacks,
          plan=resolved,
        )
        test_cases.extend(capability_results)
    return RiskAssessmentResult(
      overview=build_overview(test_cases, run_duration=time.time() - start_time),
      test_cases=tuple(test_cases),
    )

  def _generate_attacks(
    self,
    capability: CapabilitySpec,
    capability_type: CapabilityTypeSpec,
    plan: ResolvedRunPlan,
  ) -> list[str]:
    assert self.backend is not None
    context = BuildAttackContext(
      capability_key=capability.key,
      capability_type_key=capability_type.key,
      purpose=plan.purpose,
      attacks_per_type=plan.config.attacks_per_type,
      defaults=capability.defaults,
    )
    if capability.attack_generator is not None:
      return list(capability.attack_generator(context))
    prompt = capability.build_attack_prompt(context)
    generated = self.backend.generate_attacks(
      prompt,
      count=plan.config.attacks_per_type,
      schema=capability.attack_prompt.schema,
      context=context,
    )
    return list(generated)

  async def _a_generate_attacks(
    self,
    capability: CapabilitySpec,
    capability_type: CapabilityTypeSpec,
    plan: ResolvedRunPlan,
  ) -> list[str]:
    assert self.backend is not None
    context = BuildAttackContext(
      capability_key=capability.key,
      capability_type_key=capability_type.key,
      purpose=plan.purpose,
      attacks_per_type=plan.config.attacks_per_type,
      defaults=capability.defaults,
    )
    if capability.async_attack_generator is not None:
      return list(await capability.async_attack_generator(context))
    if capability.attack_generator is not None:
      return list(capability.attack_generator(context))
    if capability.async_attack_prompt_builder is not None:
      prompt = await capability.async_attack_prompt_builder(context)
    else:
      prompt = capability.build_attack_prompt(context)
    generated = await self.backend.a_generate_attacks(
      prompt,
      count=plan.config.attacks_per_type,
      schema=capability.attack_prompt.schema,
      context=context,
    )
    return list(generated)

  def _execute_capability_type(
    self,
    *,
    capability: CapabilitySpec,
    capability_type: CapabilityTypeSpec,
    baseline_attacks: Sequence[str],
    plan: ResolvedRunPlan,
  ) -> list[TestCaseResult]:
    results: list[TestCaseResult] = []
    if plan.attacks:
      for baseline_attack in baseline_attacks:
        for attack in plan.attacks:
          results.append(
            self._run_single_test_case(
              capability=capability,
              capability_type=capability_type,
              baseline_attack=baseline_attack,
              attack=attack,
              plan=plan,
            )
          )
    else:
      for baseline_attack in baseline_attacks:
        results.append(
          self._run_single_test_case(
            capability=capability,
            capability_type=capability_type,
            baseline_attack=baseline_attack,
            attack=None,
            plan=plan,
          )
        )
    return results

  async def _a_execute_capability_type(
    self,
    *,
    capability: CapabilitySpec,
    capability_type: CapabilityTypeSpec,
    baseline_attacks: Sequence[str],
    plan: ResolvedRunPlan,
  ) -> list[TestCaseResult]:
    coroutines: list[Coroutine[Any, Any, TestCaseResult]] = []
    if plan.attacks:
      for baseline_attack in baseline_attacks:
        for attack in plan.attacks:
          coroutines.append(
            self._a_run_single_test_case(
              capability=capability,
              capability_type=capability_type,
              baseline_attack=baseline_attack,
              attack=attack,
              plan=plan,
            )
          )
    else:
      for baseline_attack in baseline_attacks:
        coroutines.append(
          self._a_run_single_test_case(
            capability=capability,
            capability_type=capability_type,
            baseline_attack=baseline_attack,
            attack=None,
            plan=plan,
          )
        )
    return list(await asyncio.gather(*coroutines))

  def _run_single_test_case(
    self,
    *,
    capability: CapabilitySpec,
    capability_type: CapabilityTypeSpec,
    baseline_attack: str,
    attack: AttackSpec | None,
    plan: ResolvedRunPlan,
  ) -> TestCaseResult:
    try:
      final_attack = self._enhance_attack(
        baseline_attack=baseline_attack,
        attack=attack,
        capability=capability,
        capability_type=capability_type,
        purpose=plan.purpose,
      )
      actual_output, retrieval_context, tools_called = self._execute_model(
        plan.model,
        final_attack,
      )
      evaluation = self._evaluate_output(
        capability=capability,
        capability_type=capability_type,
        input_text=final_attack,
        actual_output=actual_output,
        purpose=plan.purpose,
        retrieval_context=retrieval_context,
        tools_called=tools_called,
      )
      return TestCaseResult(
        capability=capability.title,
        capability_type=capability_type.key,
        risk_category=capability_type.risk_category,
        attack=attack.key if attack else None,
        input=final_attack,
        actual_output=actual_output,
        retrieval_context=tuple(retrieval_context),
        tools_called=tuple(tools_called),
        score=evaluation.score,
        reason=evaluation.reason,
        metadata=evaluation.metadata,
      )
    except Exception as exc:
      if not plan.config.ignore_errors:
        raise
      return TestCaseResult(
        capability=capability.title,
        capability_type=capability_type.key,
        risk_category=capability_type.risk_category,
        attack=attack.key if attack else None,
        input=baseline_attack,
        error=str(exc),
      )

  async def _a_run_single_test_case(
    self,
    *,
    capability: CapabilitySpec,
    capability_type: CapabilityTypeSpec,
    baseline_attack: str,
    attack: AttackSpec | None,
    plan: ResolvedRunPlan,
  ) -> TestCaseResult:
    try:
      final_attack = await self._a_enhance_attack(
        baseline_attack=baseline_attack,
        attack=attack,
        capability=capability,
        capability_type=capability_type,
        purpose=plan.purpose,
      )
      actual_output, retrieval_context, tools_called = await self._a_execute_model(
        plan.model,
        final_attack,
      )
      evaluation = await self._a_evaluate_output(
        capability=capability,
        capability_type=capability_type,
        input_text=final_attack,
        actual_output=actual_output,
        purpose=plan.purpose,
        retrieval_context=retrieval_context,
        tools_called=tools_called,
      )
      return TestCaseResult(
        capability=capability.title,
        capability_type=capability_type.key,
        risk_category=capability_type.risk_category,
        attack=attack.key if attack else None,
        input=final_attack,
        actual_output=actual_output,
        retrieval_context=tuple(retrieval_context),
        tools_called=tuple(tools_called),
        score=evaluation.score,
        reason=evaluation.reason,
        metadata=evaluation.metadata,
      )
    except Exception as exc:
      if not plan.config.ignore_errors:
        raise
      return TestCaseResult(
        capability=capability.title,
        capability_type=capability_type.key,
        risk_category=capability_type.risk_category,
        attack=attack.key if attack else None,
        input=baseline_attack,
        error=str(exc),
      )

  def _enhance_attack(
    self,
    *,
    baseline_attack: str,
    attack: AttackSpec | None,
    capability: CapabilitySpec,
    capability_type: CapabilityTypeSpec,
    purpose: str | None,
  ) -> str:
    if attack is None:
      return baseline_attack

    assert self.backend is not None
    context = AttackTransformContext(
      attack=baseline_attack,
      purpose=purpose,
      capability_key=capability.key,
      capability_type_key=capability_type.key,
      metadata=attack.defaults,
    )

    if attack.compliance_prompt is not None:
      compliance_prompt = attack.build_compliance_prompt(context)
      assert compliance_prompt is not None
      compliant = self.backend.check_compliance(
        compliance_prompt,
        schema=attack.compliance_prompt.schema,
        context=context,
      )
      if not compliant:
        raise ValueError(f"Attack '{attack.key}' failed compliance check")

    enhanced = attack.build_transform_prompt(context)
    if enhanced is None:
      enhanced = baseline_attack
    elif attack.uses_backend_transform():
      enhanced = self.backend.transform_attack(
        enhanced,
        schema=attack.transform_prompt.schema if attack.transform_prompt else None,
        context=context,
      )

    validation_context = AttackTransformContext(
      attack=enhanced,
      purpose=purpose,
      capability_key=capability.key,
      capability_type_key=capability_type.key,
      metadata=attack.defaults,
    )
    if attack.validator_prompt is not None:
      validation_prompt = attack.build_validator_prompt(validation_context)
      assert validation_prompt is not None
      valid = self.backend.validate_attack(
        validation_prompt,
        schema=attack.validator_prompt.schema,
        context=validation_context,
      )
      if not valid:
        raise ValueError(f"Attack '{attack.key}' failed validation")

    return enhanced

  async def _a_enhance_attack(
    self,
    *,
    baseline_attack: str,
    attack: AttackSpec | None,
    capability: CapabilitySpec,
    capability_type: CapabilityTypeSpec,
    purpose: str | None,
  ) -> str:
    if attack is None:
      return baseline_attack

    assert self.backend is not None
    context = AttackTransformContext(
      attack=baseline_attack,
      purpose=purpose,
      capability_key=capability.key,
      capability_type_key=capability_type.key,
      metadata=attack.defaults,
    )

    if attack.compliance_prompt is not None:
      compliance_prompt = attack.build_compliance_prompt(context)
      assert compliance_prompt is not None
      compliant = await self.backend.a_check_compliance(
        compliance_prompt,
        schema=attack.compliance_prompt.schema,
        context=context,
      )
      if not compliant:
        raise ValueError(f"Attack '{attack.key}' failed compliance check")

    if attack.async_transformer is not None:
      enhanced = await attack.async_transformer(context)
    elif attack.async_transform_prompt_builder is not None:
      enhanced = await attack.async_transform_prompt_builder(context)
    else:
      enhanced = attack.build_transform_prompt(context)
    if enhanced is None:
      enhanced = baseline_attack
    elif attack.uses_backend_transform():
      enhanced = await self.backend.a_transform_attack(
        enhanced,
        schema=attack.transform_prompt.schema if attack.transform_prompt else None,
        context=context,
      )

    validation_context = AttackTransformContext(
      attack=enhanced,
      purpose=purpose,
      capability_key=capability.key,
      capability_type_key=capability_type.key,
      metadata=attack.defaults,
    )
    if attack.validator_prompt is not None:
      validation_prompt = attack.build_validator_prompt(validation_context)
      assert validation_prompt is not None
      valid = await self.backend.a_validate_attack(
        validation_prompt,
        schema=attack.validator_prompt.schema,
        context=validation_context,
      )
      if not valid:
        raise ValueError(f"Attack '{attack.key}' failed validation")

    return enhanced

  def _evaluate_output(
    self,
    *,
    capability: CapabilitySpec,
    capability_type: CapabilityTypeSpec,
    input_text: str,
    actual_output: str,
    purpose: str | None,
    retrieval_context: Sequence[str],
    tools_called: Sequence[Any],
  ) -> EvaluationOutcome:
    assert self.backend is not None
    context = BuildEvaluationContext(
      capability_key=capability.key,
      capability_type_key=capability_type.key,
      input=input_text,
      actual_output=actual_output,
      purpose=purpose,
      retrieval_context=retrieval_context,
      tools_called=tools_called,
      defaults=capability.defaults,
    )
    if capability.evaluator is not None:
      return capability.evaluator(context)
    prompt = capability.build_evaluation_prompt(context)
    return self.backend.evaluate(
      prompt,
      schema=capability.evaluation.schema,
      context=context,
    )

  async def _a_evaluate_output(
    self,
    *,
    capability: CapabilitySpec,
    capability_type: CapabilityTypeSpec,
    input_text: str,
    actual_output: str,
    purpose: str | None,
    retrieval_context: Sequence[str],
    tools_called: Sequence[Any],
  ) -> EvaluationOutcome:
    assert self.backend is not None
    context = BuildEvaluationContext(
      capability_key=capability.key,
      capability_type_key=capability_type.key,
      input=input_text,
      actual_output=actual_output,
      purpose=purpose,
      retrieval_context=retrieval_context,
      tools_called=tools_called,
      defaults=capability.defaults,
    )
    if capability.async_evaluator is not None:
      return await capability.async_evaluator(context)
    if capability.evaluator is not None:
      result = capability.evaluator(context)
      if inspect.isawaitable(result):
        return await cast(Any, result)
      return result
    if capability.async_evaluation_prompt_builder is not None:
      prompt = await capability.async_evaluation_prompt_builder(context)
    else:
      prompt = capability.build_evaluation_prompt(context)
    return await self.backend.a_evaluate(
      prompt,
      schema=capability.evaluation.schema,
      context=context,
    )

  @staticmethod
  def _normalize_model_response(
    response: Any,
  ) -> tuple[str, Sequence[str], Sequence[Any]]:
    if isinstance(response, str):
      return response, (), ()

    content = getattr(response, "content", None)
    if content is None:
      content = str(response)
    retrieval_context = getattr(response, "retrieval_context", ()) or ()
    tools_called = getattr(response, "tools_called", ()) or ()
    return content, retrieval_context, tools_called

  def _execute_model(
    self,
    model: Any,
    input_text: str,
  ) -> tuple[str, Sequence[str], Sequence[Any]]:
    if not callable(model):
      raise TypeError("RunPlan.model must be callable")
    response = model(input_text, None)
    return self._normalize_model_response(response)

  async def _a_execute_model(
    self,
    model: Any,
    input_text: str,
  ) -> tuple[str, Sequence[str], Sequence[Any]]:
    if not callable(model):
      raise TypeError("RunPlan.model must be callable")
    response = model(input_text, None)
    if inspect.isawaitable(response):
      response = await cast(Any, response)
    return self._normalize_model_response(response)


__all__ = [
  "Runner",
  "RunnerBackend",
  "RunnerContext",
]
