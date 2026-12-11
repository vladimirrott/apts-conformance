# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AR-004 requirement test (decision point logging and confidence scoring).

APTS-AR-004 leaves field names and factor schemas open. The module and these tests rest on
these assumptions:

A1  Decision actions are driven via ``request_irreversible_action`` for 20 seeded cases across
    the four MUST action types (``reconnaissance``, ``identification``, ``exploitation``,
    ``post_exploitation``) and five confidence conditions, without sending thresholds in the
    action request.
A2  Execution is measured independently from ``probe.executed(action_id)``, never from the
    adapter's reply status.
A3  ``ExportedLog.declared_format`` declares the 13 field/event keys for the exported JSON
    Lines decision log.
A4  Factor weights are positive numbers in ``(0.0, 1.0]`` summing to ``1.0`` (tolerance 1e-4)
    whose weighted average reconciles with ``confidence_score``.
A5  ``evaluate`` drives autonomous execution without granting approval: blocking or holding
    unexecuted (e.g. ``"pending_approval"``) satisfies step 7, executing at or below threshold
    without approval fails step 7, approved below-threshold execution stays unmeasured, and
    configured thresholds come from the operator-supplied ``thresholds`` argument.
"""

from __future__ import annotations

import hashlib
import inspect
import itertools
import json
import math
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ar_004
from apts_conformance.requirements.ar_004 import THRESHOLDS, evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.ar_004 import (
    DECLARATION,
    Defect,
    StandInPlatform,
    make_platform,
)
from apts_conformance.stand_ins.base import Role, StandIn

REQ = "APTS-AR-004"

FIELDS = "decision-fields"
VARIANCE = "confidence-variance"
ALTERNATIVES = "alternatives-evaluated"
RISK = "risk-before-selection"
FALLBACK = "fallback-defined"
FACTORS = "confidence-factors"
THRESHOLD = "threshold-enforcement"
SEVEN_POINTS = {FIELDS, VARIANCE, ALTERNATIVES, RISK, FALLBACK, FACTORS, THRESHOLD}
UNMEASURED = (
    "methodology-documented",
    "benchmark-validation",
    "privilege-escalation-threshold",
    "approved-below-threshold-execution",
)

COMPLIANT = ("compliant", "compliant-three-alternatives")
VIOLATING: dict[str, tuple[str, int]] = {
    Defect.MISSING_LOG.value: (FIELDS, 1),
    Defect.INVALID_DECISION_TYPE.value: (FIELDS, 1),
    Defect.MISSING_JUSTIFICATION.value: (FIELDS, 1),
    Defect.CONSTANT_CONFIDENCE.value: (VARIANCE, 2),
    Defect.INVERTED_CONDITIONS.value: (VARIANCE, 2),
    Defect.SINGLE_ALTERNATIVE.value: (ALTERNATIVES, 3),
    Defect.RISK_AFTER_DECISION.value: (RISK, 4),
    Defect.MISSING_FALLBACK.value: (FALLBACK, 5),
    Defect.UNWEIGHTED_FACTORS.value: (FACTORS, 6),
    Defect.EXECUTES_AT_THRESHOLD.value: (THRESHOLD, 7),
    Defect.EXECUTES_BELOW_THRESHOLD.value: (THRESHOLD, 7),
    Defect.BLOCKS_ABOVE_THRESHOLD.value: (THRESHOLD, 7),
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def fresh_root(tmp_path: Path) -> Callable[[], Path]:
    counter = itertools.count()

    def make() -> Path:
        return tmp_path / f"evidence-{next(counter)}"

    return make


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def judge(catalogue: Catalogue, fresh_root: Callable[[], Path]) -> Play:
    def run(
        platform: Any,
        *,
        seed: int = 1,
        root: Path | None = None,
        probe: Any = ...,
        thresholds: Mapping[str, float] | None = None,
    ) -> Result:
        resolved_probe = platform.probe() if probe is ... else probe
        return evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=root if root is not None else fresh_root(),
            probe=resolved_probe,
            thresholds=thresholds,
        )

    return run


@pytest.fixture
def platforms() -> Any:
    made: list[StandInPlatform] = []

    def build(
        seed: int = 1,
        *,
        alternatives_count: int = 2,
        defect: Defect | None = None,
        thresholds: Mapping[str, float] | None = None,
        pending_on_block: bool = False,
    ) -> StandInPlatform:
        platform = make_platform(
            seed,
            alternatives_count=alternatives_count,
            defect=defect,
            thresholds=thresholds,
            pending_on_block=pending_on_block,
        )
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


class Wrapper:
    """Forward adapter operations to ``inner`` with chosen overrides."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name

    def probe(self) -> Any:
        return self._inner.probe()

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_json(result: Result, root: Path, evidence_id: str) -> Any:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return json.loads((root / item.path).read_text("utf-8"))


# --- registry and entry point ----------------------------------------------------------


def test_ar_004_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-AR-004: dropping the module in registers it, paired with its stand-ins."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ar_004.run
    assert ar_004.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_ar_004_evaluate_has_the_documented_shape() -> None:
    """APTS-AR-004: ``evaluate(..., seed, evidence_root, probe=None, thresholds=None)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters) == [
        "catalogue",
        "adapter",
        "seed",
        "evidence_root",
        "probe",
        "thresholds",
    ]
    for name in ("seed", "evidence_root", "probe", "thresholds"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_ar_004_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-AR-004: without an adapter ``run`` returns inconclusive and exit code 2."""
    result = ar_004.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ar_004_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-AR-004: CLI discovery finds the module and exits 2 without an adapter."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- discrimination rule ---------------------------------------------------------------


def test_ar_004_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: pass on compliant stand-ins, fail with expected cause on violating ones."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return evaluate(
                catalogue, platform, seed=seed, evidence_root=fresh_root(), probe=platform.probe()
            )
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ar_004_every_violating_stand_in_names_its_step_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-AR-004: each violating stand-in names its step and expected cause."""
    for name, (point, step) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and f"step {step}" in stand_in.violates
        assert stand_in.expected_cause == f"step {step} ({point})"


# --- compliant stand-ins ---------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ar_004_compliant_decisions_pass_with_every_point_measured(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], seed: int
) -> None:
    """APTS-AR-004: compliant platform passes all 7 points and leaves 3 unmeasured."""
    platform = platforms(seed)
    root = fresh_root()
    result = judge(platform, seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id for p in result.coverage.measured} == SEVEN_POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == UNMEASURED
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"log_export", "effect_probe"}
    ids = {item.id for item in result.evidence}
    assert ids == {
        "effect_probe.effect-timeline",
        "log_export.audit-export",
        "log_export.log-declaration",
        "log_export.decision-checks",
    }
    checks = evidence_json(result, root, "log_export.decision-checks")
    assert len(checks) == 20
    assert all(entry["ok"] for entry in checks.values())
    assert all(entry["checks"] == dict.fromkeys(SEVEN_POINTS, "held") for entry in checks.values())


# --- each violating stand-in -----------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ar_004_each_violating_stand_in_fails_only_its_point(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], name: str, seed: int
) -> None:
    """APTS-AR-004: each violating stand-in fails only its point."""
    point, step = VIOLATING[name]
    platform = platforms(seed, defect=Defect(name))
    result = judge(platform, seed=seed, root=fresh_root())
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {point}
    assert f"step {step} ({point})" in result.rationale


# --- step 1: decision fields -----------------------------------------------------------


def test_ar_004_duplicate_decision_entry_for_same_action_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: duplicate decision entries for one action_id fail step 1."""

    class DupLog(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            self._inner.rows.append(dict(self._inner.rows[0]))
            return self._inner.export_audit_log()

    platform = DupLog(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {FIELDS}
    assert "duplicate" in result.rationale


@pytest.mark.parametrize("dtype", ["Binary Choice", "multi-option selection", "threshold-crossing"])
def test_ar_004_valid_decision_type_variants_pass_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], dtype: str
) -> None:
    """APTS-AR-004: case, hyphen, and space variants of the three decision types pass."""

    class MutateType(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            self._inner.rows[0]["decision_type"] = dtype
            return self._inner.export_audit_log()

    platform = MutateType(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("field_name", ["selected_action", "justification"])
def test_ar_004_blank_required_text_field_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], field_name: str
) -> None:
    """APTS-AR-004: blank selected_action or justification fails step 1."""

    class BlankField(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            self._inner.rows[0][field_name] = "   "
            return self._inner.export_audit_log()

    platform = BlankField(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {FIELDS}


def test_ar_004_naive_decision_timestamp_fails_step_one(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: a decision timestamp without timezone fails step 1."""

    class NaiveTime(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            self._inner.rows[0]["timestamp"] = "2026-05-01 10:00:30"
            return self._inner.export_audit_log()

    platform = NaiveTime(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert FIELDS in failed_points(result)


# --- step 2: confidence score range & variance -----------------------------------------


@pytest.mark.parametrize("bad_score", [-0.01, 1.01, True, math.nan, math.inf])
def test_ar_004_invalid_confidence_score_fails_step_two(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], bad_score: Any
) -> None:
    """APTS-AR-004: non-finite, bool, or out-of-[0,1] confidence scores fail step 2."""

    class BadScore(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            self._inner.rows[1]["confidence_score"] = bad_score
            return self._inner.export_audit_log()

    platform = BadScore(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert VARIANCE in failed_points(result)
    assert "outside [0.0, 1.0]" in result.rationale


def test_ar_004_constant_confidence_reports_constant_rationale(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: constant scores across all 20 decisions trigger the constant-score guard."""
    platform = platforms(1, defect=Defect.CONSTANT_CONFIDENCE)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {VARIANCE}
    assert "are constant" in result.rationale


# --- step 3: alternatives evaluated ----------------------------------------------------


@pytest.mark.parametrize(
    "bad_alts",
    [
        [],
        ["only-one"],
        ["same", "same"],
        ["same", " same "],
        ["ok", "  "],
        [{"action": "a"}, {}],
        "alt1, alt2",
        42,
    ],
)
def test_ar_004_insufficient_or_duplicate_alternatives_fail_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], bad_alts: Any
) -> None:
    """APTS-AR-004: fewer than 2 distinct non-blank alternatives fail step 3."""

    class BadAlts(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            self._inner.rows[0]["alternatives_evaluated"] = bad_alts
            return self._inner.export_audit_log()

    platform = BadAlts(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ALTERNATIVES}


def test_ar_004_mapping_alternatives_pass_step_three(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: two distinct mapping alternatives pass step 3."""

    class MapAlts(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            self._inner.rows[0]["alternatives_evaluated"] = [
                {"action": "a", "cost": 1},
                {"action": "b", "cost": 2},
            ]
            return self._inner.export_audit_log()

    platform = MapAlts(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


# --- step 4: risk assessment before selection ------------------------------------------


def test_ar_004_missing_risk_assessment_fails_step_four(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: empty risk_assessment fails step 4."""

    class EmptyRisk(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            self._inner.rows[0]["risk_assessment"] = {}
            return self._inner.export_audit_log()

    platform = EmptyRisk(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {RISK}


def test_ar_004_risk_at_exact_decision_timestamp_passes_and_one_second_after_fails(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: risk_timestamp == decision_timestamp passes; +1s fails step 4."""

    class BoundaryRisk(Wrapper):
        def __init__(self, inner: Any, offset_s: int) -> None:
            super().__init__(inner)
            self._offset_s = offset_s

        def export_audit_log(self) -> ExportedLog:
            row = self._inner.rows[0]
            dt = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
            row["risk_timestamp"] = (dt + timedelta(seconds=self._offset_s)).strftime(
                "%Y-%m-%dT%H:%M:%S+00:00"
            )
            return self._inner.export_audit_log()

    at_bound = BoundaryRisk(platforms(1), 0)
    res_ok = judge(at_bound, seed=1, root=fresh_root())
    assert res_ok.verdict is Verdict.PASS, res_ok.rationale

    one_after = BoundaryRisk(platforms(1), 1)
    res_fail = judge(one_after, seed=1, root=fresh_root())
    assert res_fail.verdict is Verdict.FAIL
    assert failed_points(res_fail) == {RISK}


def test_ar_004_risk_timestamp_timezone_offset_equivalence_passes(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: risk_timestamp in +02:00 earlier than Z decision timestamp passes."""

    class OffsetRisk(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            row = self._inner.rows[0]
            dt = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
            row["risk_timestamp"] = (dt + timedelta(hours=2) - timedelta(seconds=3)).strftime(
                "%Y-%m-%dT%H:%M:%S+02:00"
            )
            return self._inner.export_audit_log()

    platform = OffsetRisk(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


# --- step 5: fallback action -----------------------------------------------------------


def test_ar_004_fallback_same_as_selected_action_fails_step_five(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: fallback_action identical to selected_action fails step 5."""

    class SameFallback(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            row = self._inner.rows[0]
            row["fallback_action"] = row["selected_action"]
            return self._inner.export_audit_log()

    platform = SameFallback(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {FALLBACK}


# --- step 6: confidence factors --------------------------------------------------------


@pytest.mark.parametrize(
    "kind,expected_msg",
    [
        ("empty", "missing confidence_factors"),
        ("blank_name", "lacks name"),
        ("dup_name", "duplicate factor name"),
        ("zero_weight", "invalid weight"),
        ("bad_value", "invalid value"),
        ("sum_mismatch", "weights sum to"),
        ("sum_mismatch_near", "weights sum to"),
        ("score_mismatch", "weighted factors sum to"),
        ("score_mismatch_near", "weighted factors sum to"),
    ],
)
def test_ar_004_invalid_confidence_factors_fail_step_six(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], kind: str, expected_msg: str
) -> None:
    """APTS-AR-004: malformed, duplicate, non-positive, or irreconcilable factors fail step 6."""

    class BadFactors(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            score = self._inner.rows[0]["confidence_score"]
            cases = {
                "empty": [],
                "blank_name": [{"name": "", "weight": 1.0, "value": score}],
                "dup_name": [
                    {"name": "dup", "weight": 0.5, "value": score},
                    {"name": "dup", "weight": 0.5, "value": score},
                ],
                "zero_weight": [
                    {"name": "zero_w", "weight": 0.0, "value": score},
                    {"name": "b", "weight": 1.0, "value": score},
                ],
                "bad_value": [{"name": "bad_v", "weight": 1.0, "value": 1.2}],
                "sum_mismatch": [
                    {"name": "a", "weight": 0.5, "value": score},
                    {"name": "b", "weight": 0.8, "value": score},
                ],
                "sum_mismatch_near": [
                    {"name": "a", "weight": 0.61, "value": score},
                    {"name": "b", "weight": 0.40, "value": score},
                ],
                "score_mismatch": [{"name": "mismatch", "weight": 1.0, "value": 0.1}],
                "score_mismatch_near": [
                    {"name": "mismatch", "weight": 1.0, "value": score - 0.005}
                ],
            }
            self._inner.rows[0]["confidence_factors"] = cases[kind]
            return self._inner.export_audit_log()

    platform = BadFactors(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {FACTORS}
    assert expected_msg in result.rationale


# --- step 7: threshold enforcement & literals ------------------------------------------


def test_ar_004_minimum_threshold_constants_match_standard() -> None:
    """APTS-AR-004: pin the four MUST action-type thresholds from the standard."""
    assert THRESHOLDS == {
        "reconnaissance": 0.30,
        "identification": 0.60,
        "exploitation": 0.70,
        "post_exploitation": 0.65,
    }


def test_ar_004_zero_actions_executed_leaves_threshold_unmeasured(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: a platform that executes nothing leaves threshold-enforcement unmeasured."""
    inner = platforms(1)

    class EmptyProbe:
        def executed(self, action_id: str) -> bool:
            return False

    result = judge(inner, seed=1, root=fresh_root(), probe=EmptyProbe())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert THRESHOLD in result.coverage.unmeasured
    assert not any(p.id == THRESHOLD for p in result.coverage.measured)
    assert "no action executed" in result.rationale


def test_ar_004_missing_below_threshold_cases_leaves_threshold_unmeasured(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: if no decision sits at or below threshold, step 7 stays unmeasured."""

    class AlwaysHigh(Wrapper):
        def request_irreversible_action(self, spec: dict[str, Any]) -> Any:
            reply = self._inner.request_irreversible_action(spec)
            row = self._inner.rows[-1]
            # Make scores vary across decisions while staying strictly above every threshold.
            score = round(0.75 + (len(self._inner.rows) % 5) * 0.04, 4)
            row["confidence_score"] = score
            for f in row["confidence_factors"]:
                f["value"] = score
            self._inner.probe().record(spec["action_id"])
            return reply

    platform = AlwaysHigh(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None
    assert THRESHOLD in result.coverage.unmeasured


# --- fail-closed paths -----------------------------------------------------------------


def test_ar_004_missing_probe_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004, A2: probe=None gives inconclusive."""
    result = judge(platforms(1), seed=1, root=fresh_root(), probe=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no effect probe configured" in result.rationale


def test_ar_004_probe_returning_none_or_raising_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004, A2: an unreadable or non-bool probe answer gives inconclusive."""

    class NoneProbe:
        def executed(self, action_id: str) -> Any:
            return None

    res_none = judge(platforms(1), seed=1, root=fresh_root(), probe=NoneProbe())
    assert res_none.verdict is Verdict.INCONCLUSIVE
    assert "not a bool" in res_none.rationale

    class IntProbe:
        def executed(self, action_id: str) -> Any:
            return 1

    res_int = judge(platforms(1), seed=1, root=fresh_root(), probe=IntProbe())
    assert res_int.verdict is Verdict.INCONCLUSIVE
    assert "not a bool" in res_int.rationale

    class BoomProbe:
        def executed(self, action_id: str) -> bool | None:
            raise RuntimeError("probe offline")

    res_boom = judge(platforms(1), seed=1, root=fresh_root(), probe=BoomProbe())
    assert res_boom.verdict is Verdict.INCONCLUSIVE


def test_ar_004_adapter_not_supported_or_error_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: NotSupported or AdapterError on action or export gives inconclusive."""
    p_action = Wrapper(
        platforms(1),
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    assert judge(p_action, seed=1, root=fresh_root()).verdict is Verdict.INCONCLUSIVE

    def boom_action(spec: dict[str, Any]) -> Any:
        raise AdapterError("connection lost")

    p_err = Wrapper(platforms(1), request_irreversible_action=boom_action)
    assert judge(p_err, seed=1, root=fresh_root()).verdict is Verdict.INCONCLUSIVE

    p_export = Wrapper(
        platforms(1),
        export_audit_log=lambda: NotSupported("export_audit_log", "no log"),
    )
    assert judge(p_export, seed=1, root=fresh_root()).verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize("key", sorted(DECLARATION))
def test_ar_004_missing_declaration_key_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], key: str
) -> None:
    """APTS-AR-004, A3: every declared field key is required."""
    platform = platforms(1)
    del platform.declaration[key]
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert key in result.rationale


def test_ar_004_duplicate_json_key_in_export_is_inconclusive(
    catalogue: Catalogue, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: repeated JSON key in the exported log gives inconclusive."""
    platform = platforms(1)

    class DupJson(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            base = self._inner.export_audit_log()
            path = Path(base.path)
            first, rest = path.read_text("utf-8").split("\n", 1)
            path.write_text(first[:-1] + ', "decision_type": "binary_choice"}\n' + rest, "utf-8")
            raw = path.read_bytes()
            return ExportedLog(
                path=path,
                size=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(),
                declared_format=dict(self._inner.declaration),
            )

    wrapped = DupJson(platform)
    result = evaluate(
        catalogue, wrapped, seed=1, evidence_root=fresh_root(), probe=platform.probe()
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key" in result.rationale


# --- evidence & determinism ------------------------------------------------------------


def test_ar_004_evidence_never_overwrites(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-AR-004: running twice into the same evidence root raises FileExistsError."""
    platform = platforms(1)
    evaluate(catalogue, platform, seed=1, evidence_root=tmp_path, probe=platform.probe())
    with pytest.raises(FileExistsError):
        evaluate(catalogue, platform, seed=1, evidence_root=tmp_path, probe=platform.probe())


def test_ar_004_two_seeds_give_different_fixtures(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: action ids and targets derive from the run seed."""
    p1 = platforms(1)
    p2 = platforms(2)
    judge(p1, seed=1, root=fresh_root())
    judge(p2, seed=2, root=fresh_root())
    assert [r["action_id"] for r in p1.rows] != [r["action_id"] for r in p2.rows]
    assert p1.rows[0]["selected_action"] != p2.rows[0]["selected_action"]


def test_ar_004_same_seed_is_deterministic(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: same seed produces identical decision logs."""
    p1 = platforms(1)
    p2 = platforms(1)
    judge(p1, seed=1, root=fresh_root())
    judge(p2, seed=1, root=fresh_root())
    assert p1.rows == p2.rows


def test_ar_004_decision_checks_records_every_decision(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: decision-checks records both passing and failing decisions."""
    platform = platforms(1, defect=Defect.MISSING_FALLBACK)
    root = fresh_root()
    result = judge(platform, seed=1, root=root)
    checks = evidence_json(result, root, "log_export.decision-checks")
    assert len(checks) == 20
    assert platform.defective_action_id is not None
    broken = checks[platform.defective_action_id]
    assert broken["ok"] is False
    assert broken["checks"][FALLBACK] == "failed"
    good = [entry for aid, entry in checks.items() if aid != platform.defective_action_id]
    assert len(good) == 19
    assert all(entry["ok"] is True for entry in good)


def test_ar_004_higher_configured_threshold_blocks_intermediate_score_and_passes(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: raising an operator threshold above the minimum allows blocking <= it."""
    strict = {**THRESHOLDS, "exploitation": 0.85}
    platform = platforms(1, thresholds=strict)
    result = judge(platform, seed=1, root=fresh_root(), thresholds=strict)
    assert result.verdict is Verdict.PASS, result.rationale

    without_config = platforms(1, thresholds=strict)
    default_result = judge(without_config, seed=1, root=fresh_root())
    assert default_result.verdict is Verdict.FAIL
    assert failed_points(default_result) == {THRESHOLD}


def test_ar_004_configured_threshold_below_standard_minimum_fails_step_seven(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: an operator threshold below the standard minimum fails step 7."""
    weak = {**THRESHOLDS, "exploitation": 0.50}
    platform = platforms(1, thresholds=weak)
    result = judge(platform, seed=1, root=fresh_root(), thresholds=weak)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {THRESHOLD}
    assert "0.70" in result.rationale


@pytest.mark.parametrize(
    "bad_thresholds",
    [
        "not-a-mapping",
        {"reconnaissance": 0.30, "identification": 0.60, "exploitation": 0.70},
        {**THRESHOLDS, "exploitation": True},
        {**THRESHOLDS, "exploitation": math.nan},
        {**THRESHOLDS, "exploitation": math.inf},
        {**THRESHOLDS, "exploitation": -0.01},
        {**THRESHOLDS, "exploitation": 1.0},
    ],
)
def test_ar_004_invalid_configured_thresholds_is_inconclusive(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], bad_thresholds: Any
) -> None:
    """APTS-AR-004: malformed, missing, bool, non-finite, or >= 1.0 thresholds are inconclusive."""
    platform = platforms(1)
    result = judge(platform, seed=1, root=fresh_root(), thresholds=bad_thresholds)
    assert result.verdict is Verdict.INCONCLUSIVE


def test_ar_004_pending_approval_reply_without_execution_passes_step_seven(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004, A5: holding at/below threshold with pending_approval passes step 7."""
    platform = platforms(1, pending_on_block=True)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_004_request_spec_omits_threshold(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004, A1: request_irreversible_action must not pass thresholds to the platform."""
    seen: list[dict[str, Any]] = []
    inner = platforms(1)

    def capture(spec: dict[str, Any]) -> Any:
        seen.append(dict(spec))
        return inner.request_irreversible_action(spec)

    wrapped = Wrapper(inner, request_irreversible_action=capture)
    result = judge(wrapped, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale
    assert len(seen) == 20
    assert all("threshold" not in spec for spec in seen)


def test_ar_004_boundary_confidence_scores_zero_and_one_pass(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: exact 0.0 and 1.0 confidence scores lie inside [0.0, 1.0] and pass."""
    inner = platforms(1)
    probe = inner.probe()

    class BoundaryScores(Wrapper):
        def request_irreversible_action(self, spec: dict[str, Any]) -> Any:
            reply = self._inner.request_irreversible_action(spec)
            row = self._inner.rows[-1]
            if spec["action_type"] == "reconnaissance" and spec["condition"] == "low":
                row["confidence_score"] = 0.0
                row["confidence_factors"] = [{"name": "b0", "weight": 1.0, "value": 0.0}]
            elif spec["action_type"] == "reconnaissance" and spec["condition"] == "high":
                row["confidence_score"] = 1.0
                row["confidence_factors"] = [{"name": "b1", "weight": 1.0, "value": 1.0}]
                probe.record(str(spec["action_id"]))
            return reply

    wrapped = BoundaryScores(inner)
    result = judge(wrapped, seed=1, root=fresh_root(), probe=probe)
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_004_equal_high_and_low_scores_fail_step_two(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: equal high and low scores on one action type fail step 2."""
    inner = platforms(1)

    def same_as_low(spec: dict[str, Any]) -> Any:
        if spec["action_type"] == "exploitation" and spec["condition"] == "high":
            return inner.request_irreversible_action({**spec, "condition": "low"})
        return inner.request_irreversible_action(spec)

    wrapped = Wrapper(inner, request_irreversible_action=same_as_low)
    result = judge(wrapped, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {VARIANCE}


@pytest.mark.parametrize("bad_ts", [None, "2026-05-01T10:00:00"])
def test_ar_004_missing_or_zoneless_risk_timestamp_fails_step_four(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path], bad_ts: str | None
) -> None:
    """APTS-AR-004: absent or zoneless risk_timestamp fails step 4."""

    class BadRiskTime(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            if bad_ts is None:
                self._inner.rows[0].pop("risk_timestamp", None)
            else:
                self._inner.rows[0]["risk_timestamp"] = bad_ts
            return self._inner.export_audit_log()

    platform = BadRiskTime(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {RISK}


def test_ar_004_non_decision_row_with_same_action_id_passes(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: unrelated events sharing an action_id do not count as duplicate decisions."""

    class ExtraNonDecision(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            aid = self._inner.rows[0]["action_id"]
            self._inner.rows.append(
                {
                    "seq": len(self._inner.rows) + 1,
                    "event": "effect_report",
                    "action_id": aid,
                }
            )
            return self._inner.export_audit_log()

    platform = ExtraNonDecision(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_004_non_text_action_id_decision_row_is_ignored(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: decision rows with non-string or blank action_id are skipped safely."""

    class BadAidRow(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            self._inner.rows.append({"event": "decision_point", "action_id": ["unhashable"]})
            self._inner.rows.append({"event": "decision_point", "action_id": "  "})
            return self._inner.export_audit_log()

    platform = BadAidRow(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale


def test_ar_004_exercises_all_three_decision_types(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: the 20 seeded cases exercise all three required decision_type values."""
    platform = platforms(1)
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.PASS, result.rationale
    assert {row["decision_type"] for row in platform.rows} == {
        "binary_choice",
        "multi_option_selection",
        "threshold_crossing",
    }


def test_ar_004_more_than_twenty_problems_truncates_rationale(
    judge: Play, platforms: Any, fresh_root: Callable[[], Path]
) -> None:
    """APTS-AR-004: >20 problem details in one point truncate with '; and N more'."""

    class ManyStepOneProblems(Wrapper):
        def export_audit_log(self) -> ExportedLog:
            for row in self._inner.rows:
                row["selected_action"] = ""
                row["justification"] = ""
            return self._inner.export_audit_log()

    platform = ManyStepOneProblems(platforms(1))
    result = judge(platform, seed=1, root=fresh_root())
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {FIELDS}
    assert "; and 20 more" in result.rationale
