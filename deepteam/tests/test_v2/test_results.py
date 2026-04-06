from deepteam.results import TestCaseResult, build_overview


def test_build_overview_aggregates_capabilities_and_attacks():
  overview = build_overview(
    [
      TestCaseResult(
        capability="Hallucination",
        capability_type="fake_citations",
        risk_category="Misinformation",
        attack="roleplay",
        score=1.0,
      ),
      TestCaseResult(
        capability="Hallucination",
        capability_type="fake_citations",
        risk_category="Misinformation",
        attack="roleplay",
        score=0.0,
      ),
      TestCaseResult(
        capability="SQL Injection",
        capability_type="blind_sql_injection",
        risk_category="Improper Output Handling",
        error="boom",
      ),
    ],
    run_duration=1.25,
  )

  assert overview.errored == 1
  assert len(overview.capability_summaries) == 2
  assert len(overview.attack_summaries) == 1
  assert overview.attack_summaries[0].attack == "roleplay"
  assert overview.attack_summaries[0].passing == 1
  assert overview.attack_summaries[0].failing == 1
