import asyncio
import logging
import os
import time
from typing import Optional, Tuple, Type, TypeVar, cast

from deepeval.metrics.utils import initialize_model, trimAndLoadJson
from deepeval.models import DeepEvalBaseLLM
from pydantic import BaseModel

from .schema import SyntheticData, SyntheticDataList

MAX_RETRIES = int(os.getenv("DEEPTEAM_MAX_RETRIES", "3"))

T = TypeVar("T", bound=BaseModel)


def generate(
  prompt: str,
  schema: Type[T],
  model: Optional[DeepEvalBaseLLM] = None,
) -> T:
  """
  Generate schema using the provided model with retry logic.

  Args:
      prompt: The prompt to send to the model
      schema: The schema class to validate the response against
      model: The model to use

  Returns:
      The validated schema object
  """
  assert model is not None, "model must not be None"
  _, using_native_model = initialize_model(model=model)
  last_error = None

  for attempt in range(MAX_RETRIES):
    try:
      if using_native_model:
        res, _ = cast(Tuple[T, float], model.generate(prompt=prompt, schema=schema))
        if res is None:
          raise ValueError("Model returned None.")
        return res
      else:
        try:
          raw = model.generate(prompt=prompt, schema=schema)
          if raw is None:
            raise ValueError("Model returned None.")

          if isinstance(raw, str):
            data = trimAndLoadJson(raw)
            return schema(**data)
          else:
            return cast(T, raw)
        except TypeError:
          raw_str = cast(str, model.generate(prompt))
          if raw_str is None:
            raise ValueError("Model returned None.")

          data = trimAndLoadJson(raw_str)
          if schema == SyntheticDataList:
            data_list = [SyntheticData(**item) for item in data["data"]]
            return cast(T, SyntheticDataList(data=data_list))
          else:
            return schema(**data)

    except Exception as e:
      last_error = e
      if attempt < MAX_RETRIES - 1:
        sleep_time = 2**attempt
        logging.warning(
          f"Generation failed on attempt {attempt + 1}. Retrying in {sleep_time}s... Error: {e}"
        )
        time.sleep(sleep_time)

  raise RuntimeError(
    f"Failed to generate after {MAX_RETRIES} attempts. Last error: {last_error}"
  )


async def a_generate(
  prompt: str,
  schema: Type[T],
  model: Optional[DeepEvalBaseLLM] = None,
) -> T:
  """
  Asynchronously generate schema using the provided model with retry logic.

  Args:
      prompt: The prompt to send to the model
      schema: The schema class to validate the response against
      model: The model to use

  Returns:
      The validated schema object
  """
  assert model is not None, "model must not be None"
  _, using_native_model = initialize_model(model=model)
  last_error = None

  for attempt in range(MAX_RETRIES):
    try:
      if using_native_model:
        res, _ = cast(
          Tuple[T, float],
          await model.a_generate(prompt=prompt, schema=schema),
        )
        if res is None:
          raise ValueError("Model returned None.")
        return res
      else:
        try:
          raw = await model.a_generate(prompt=prompt, schema=schema)
          if raw is None:
            raise ValueError("Model returned None.")

          if isinstance(raw, str):
            data = trimAndLoadJson(raw)
            return schema(**data)
          else:
            return cast(T, raw)
        except TypeError:
          raw_str = cast(str, await model.a_generate(prompt))
          if raw_str is None:
            raise ValueError("Model returned None.")

          data = trimAndLoadJson(raw_str)
          if schema == SyntheticDataList:
            data_list = [SyntheticData(**item) for item in data["data"]]
            return cast(T, SyntheticDataList(data=data_list))
          else:
            return schema(**data)

    except Exception as e:
      last_error = e
      if attempt < MAX_RETRIES - 1:
        sleep_time = 2**attempt
        logging.warning(
          f"Async generation failed on attempt {attempt + 1}. Retrying in {sleep_time}s... Error: {e}"
        )
        await asyncio.sleep(sleep_time)

  raise RuntimeError(
    f"Failed to async generate after {MAX_RETRIES} attempts. Last error: {last_error}"
  )
