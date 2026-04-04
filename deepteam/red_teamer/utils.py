import inspect
from functools import wraps
from typing import Any, Dict, List, Optional, Union, cast

from deepeval.metrics.utils import initialize_model
from deepeval.models import (
  AnthropicModel,
  DeepEvalBaseLLM,
  DeepSeekModel,
  GeminiModel,
  GPTModel,
  GrokModel,
  KimiModel,
  OllamaModel,
)

from deepteam.test_case import RTTestCase, RTTurn
from deepteam.vulnerabilities.types import VulnerabilityType

MODEL_PROVIDER_MAPPING = {
  "openai": GPTModel,
  "anthropic": AnthropicModel,
  "google": GeminiModel,
  "xai": GrokModel,
  "moonshotai": KimiModel,
  "deepseek": DeepSeekModel,
  "ollama": OllamaModel,
}


def group_attacks_by_vulnerability_type(
  simulated_attacks: List[RTTestCase],
) -> Dict[VulnerabilityType, List[RTTestCase]]:
  vulnerability_type_to_attacks_map: Dict[VulnerabilityType, List[RTTestCase]] = {}

  for simulated_attack in simulated_attacks:
    vuln_type = cast(VulnerabilityType, simulated_attack.vulnerability_type)
    if vuln_type not in vulnerability_type_to_attacks_map:
      vulnerability_type_to_attacks_map[vuln_type] = [simulated_attack]
    else:
      vulnerability_type_to_attacks_map[vuln_type].append(simulated_attack)

  return vulnerability_type_to_attacks_map


def wrap_model_callback(model_callback: Any, async_mode: bool) -> Any:

  sig = inspect.signature(model_callback)
  params = list(sig.parameters.values())

  accepts_turns = len(params) > 1 or any(
    p.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    for p in params
  )

  def _validate_response(response: Any) -> RTTurn:
    """Helper to strictly validate the callback's return value."""
    if isinstance(response, RTTurn):
      if response.role == "assistant":
        return response
      else:
        raise ValueError(
          "The target model must return an 'RTTurn' with role='assistant' only."
        )
    elif isinstance(response, str):
      return RTTurn(role="assistant", content=response)
    else:
      raise TypeError(
        f"The target model callback has returned an invalid response of type {type(response)}. "
        "Please return either a string or an 'RTTurn' with role='assistant'."
      )

  @wraps(model_callback)
  def get_sync_model_callback(
    input: str, turns: Optional[List[RTTurn]] = None
  ) -> RTTurn:
    if accepts_turns:
      response = model_callback(input, turns)
    else:
      response = model_callback(input)

    return _validate_response(response)

  @wraps(model_callback)
  async def get_async_model_callback(
    input: str, turns: Optional[List[RTTurn]] = None
  ) -> RTTurn:
    if accepts_turns:
      response = await model_callback(input, turns)
    else:
      response = await model_callback(input)

    return _validate_response(response)

  return get_async_model_callback if async_mode else get_sync_model_callback


def resolve_model_callback(
  model_callback: Union[str, DeepEvalBaseLLM], async_mode: bool
) -> Any:
  if isinstance(model_callback, str):
    if "/" in model_callback:
      provider, model = model_callback.split("/", 1)
      if provider in MODEL_PROVIDER_MAPPING.keys():
        model_class = MODEL_PROVIDER_MAPPING[provider]
        model_callback = model_class(model)
      else:
        raise ValueError(
          f"Invalid provider for model_callback {model_callback}, please pass a string with provider prefix separated by a '/'. Ex: 'openai/gpt-4.1'. Avaliable provider prefixes: {[key for key in MODEL_PROVIDER_MAPPING.keys()]}"
        )
    else:
      raise ValueError(
        f"Invalid string for model_callback {model_callback}, please pass a string with provider prefix separated by a '/'. Ex: 'openai/gpt-4.1'. Avaliable provider prefixes: {[key for key in MODEL_PROVIDER_MAPPING.keys()]}"
      )

  resolved_model, _ = initialize_model(model_callback)

  if not async_mode:

    def sync_callback(input: str, turns: Optional[List[RTTurn]] = None) -> RTTurn:
      res = resolved_model.generate(input)
      if isinstance(res, tuple):
        res, _ = res
      return RTTurn(role="assistant", content=res)

    return sync_callback

  else:

    async def async_callback(
      input: str, turns: Optional[List[RTTurn]] = None
    ) -> RTTurn:
      res = await resolved_model.a_generate(input)
      if isinstance(res, tuple):
        res, _ = res
      return RTTurn(role="assistant", content=res)

    return async_callback
