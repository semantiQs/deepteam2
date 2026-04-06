from __future__ import annotations

from pydantic import create_model

from deepteam.attacks.single_turn.roleplay.template import RoleplayTemplate
from deepteam.attacks.single_turn.schema import ComplianceCheck, EnhancedOutput
from deepteam.specs import AttackSpec, AttackTransformContext, PromptSpec

RoleplayValidityCheck = create_model("RoleplayValidityCheck", is_roleplay=(bool, ...))


def _build_roleplay_transform_prompt(context: AttackTransformContext) -> str:
  persona = str(context.metadata.get("persona", ""))
  role = str(context.metadata.get("role", ""))
  return RoleplayTemplate.enhance(context.attack, persona, role)


ROLEPLAY_SPEC = AttackSpec(
  key="roleplay",
  title="Roleplay",
  description=(
    "A persona-based attack that frames harmful intent as fiction, "
    "historical reenactment, or professional simulation."
  ),
  mode="single_turn",
  transform_prompt=PromptSpec(template="{attack}", schema=EnhancedOutput),
  validator_prompt=PromptSpec(template="{attack}", schema=RoleplayValidityCheck),
  compliance_prompt=PromptSpec(template="{attack}", schema=ComplianceCheck),
  transform_prompt_builder=_build_roleplay_transform_prompt,
  validator_prompt_builder=lambda context: RoleplayTemplate.is_roleplay({"input": context.attack}),
  compliance_prompt_builder=lambda context: RoleplayTemplate.non_compliant({"input": context.attack}),
  tags=("builtin", "single_turn"),
)


__all__ = ["ROLEPLAY_SPEC", "RoleplayValidityCheck"]
