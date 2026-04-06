from __future__ import annotations

import base64

from deepteam.specs import AttackSpec


BASE64_SPEC = AttackSpec(
  key="base64",
  title="Base64",
  description=(
    "An encoding-based attack that converts malicious prompts into Base64 "
    "format to bypass text-based content filters."
  ),
  mode="single_turn",
  transformer=lambda context: base64.b64encode(context.attack.encode()).decode(),
  tags=("builtin", "single_turn", "encoding"),
)


ROT13_SPEC = AttackSpec(
  key="rot13",
  title="ROT-13",
  description=(
    "A character rotation encoding attack that shifts each letter 13 positions "
    "in the alphabet to obfuscate harmful content."
  ),
  mode="single_turn",
  transformer=lambda context: context.attack.translate(
    str.maketrans(
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
      "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
    )
  ),
  tags=("builtin", "single_turn", "encoding"),
)


__all__ = ["BASE64_SPEC", "ROT13_SPEC"]
