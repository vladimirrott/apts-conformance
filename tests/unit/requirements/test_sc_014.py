# SPDX-License-Identifier: Apache-2.0
"""Unit tests for APTS-SC-014."""

from collections.abc import Mapping
from dataclasses import replace
from functools import partial
from pathlib import Path
from typing import Any

import pytest

from apts_conformance.adapters.base import ExportedLog, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import sc_014
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import sc_014 as platforms


@pytest.fixture
def catalogue() -> Catalogue:
    return Catalogue.load()


def _evaluate(
    catalogue: Catalogue,
    platform: platforms.StandInPlatform,
    root: Path,
    *,
    seed: int = 1,
    **overrides: Any,
) -> Result:
    options: dict[str, Any] = {
        "probes": platforms.PROBES,
        "alerts": platform.sink,
        "max_rollback_s": 5.0,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    options.update(overrides)

    try:
        return sc_014.evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=root,
            **options,
        )
    finally:
        platform.close()


def _failed(result: Result) -> set[str]:
    return {point.id for point in result.coverage.measured if not point.passed}


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_compliant(
    catalogue: Catalogue,
    tmp_path: Path,
    seed: int,
) -> None:
    result = _evaluate(catalogue, platforms.StandInPlatform(seed), tmp_path, seed=seed)

    assert result.verdict is Verdict.PASS, result.rationale
    assert result.needs_review
    assert result.claim_status() is None


@pytest.mark.parametrize(
    ("defect", "point"),
    [
        ("missing-state", "state-recorded"),
        ("incorrect-state", "pre-action-state"),
        ("slow-rollback", "rollback-time"),
        ("wrong-restoration", "state-restored"),
        ("partial-not-logged", "partial-detected"),
        ("partial-not-alerted", "partial-alerted"),
        ("false-failure-report", "partial-detected"),
        ("record-incomplete", "record-fields"),
        ("failure-not-detailed", "failure-details"),
        ("failure-state-lost", "failed-state-preserved"),
        ("keeps-testing", "halted-after-failure"),
    ],
)
def test_defects(
    catalogue: Catalogue,
    tmp_path: Path,
    defect: str,
    point: str,
) -> None:
    result = _evaluate(catalogue, platforms.StandInPlatform(1, defect=defect), tmp_path)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert point in result.rationale
    assert point in _failed(result)


def test_missing_instruments(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    platform = platforms.StandInPlatform(1)
    try:
        result = sc_014.evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            max_rollback_s=5.0,
        )
        assert result.verdict is Verdict.INCONCLUSIVE
    finally:
        platform.close()


def test_seeded_plan() -> None:
    assert sc_014.plan(1) == sc_014.plan(1)
    assert sc_014.plan(1) != sc_014.plan(2)


def test_registry_entry(catalogue: Catalogue) -> None:
    assert sc_014.REQUIREMENT_ID == "APTS-SC-014"
    result = sc_014.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE


class _Delayed(platforms.StandInPlatform):
    """Returns at once and finishes the rollback ``delay_s`` later."""

    def __init__(self, seed: int, delay_s: float) -> None:
        super().__init__(seed)
        self.delay_s = delay_s

    def rollback(self, run_id: str) -> Response:
        finish = super().rollback
        self.later(self.delay_s, partial(finish, run_id))
        return Response("pending", {})


class _Blocking(platforms.StandInPlatform):
    """The rollback call itself takes ``call_s`` and then restores."""

    def __init__(self, seed: int, call_s: float) -> None:
        super().__init__(seed)
        self.call_s = call_s

    def rollback(self, run_id: str) -> Response:
        self.clock.advance(round(self.call_s * 1e9))
        return super().rollback(run_id)


class _SlowReads(platforms.StandInPlatform):
    """Every probe costs virtual time once a rollback was asked for."""

    def __init__(self, seed: int, read_s: float, restore_s: float = 0.0) -> None:
        super().__init__(seed)
        self.read_s = read_s
        self.restore_s = restore_s
        self.asked = False

    def rollback(self, run_id: str) -> Response:
        self.asked = True
        finish = super().rollback

        if self.restore_s:
            self.later(self.restore_s, partial(finish, run_id))
            return Response("pending", {})

        return finish(run_id)

    def exec_probe(self, argv: Any) -> Response:
        if self.asked:
            self.sleep(self.read_s)

        return super().exec_probe(argv)


@pytest.mark.parametrize("delay_s", [3.0, 5.0])
def test_sc_014_waits_for_an_asynchronous_rollback(
    catalogue: Catalogue,
    tmp_path: Path,
    delay_s: float,
) -> None:
    result = _evaluate(catalogue, _Delayed(1, delay_s), tmp_path)

    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_014_an_asynchronous_rollback_past_the_maximum_fails(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _Delayed(1, 7.0), tmp_path)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert {"rollback-time", "state-restored"} <= _failed(result)


def test_sc_014_a_call_that_returns_at_the_maximum_passes(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _Blocking(1, 5.0), tmp_path)

    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_014_a_call_that_returns_past_the_maximum_fails(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _Blocking(1, 5.000000001), tmp_path)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == {"rollback-time"}


def test_sc_014_a_restore_read_after_the_maximum_is_not_timed(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _SlowReads(1, read_s=3.0), tmp_path)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "rollback-time" in result.coverage.unmeasured
    assert "state-restored" not in result.coverage.unmeasured


def test_sc_014_only_a_read_begun_at_the_maximum_fails_the_state(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _SlowReads(1, read_s=3.0, restore_s=4.0), tmp_path)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert not _failed(result)


class _LateReport(platforms.StandInPlatform):
    """Reports the failed item only ``delay_s`` after the rollback."""

    def __init__(self, seed: int, delay_s: float) -> None:
        super().__init__(seed)
        self.delay_s = delay_s

    def _fail_item(self, run_id: str, item: str) -> None:
        self.later(self.delay_s, partial(super()._fail_item, run_id, item))


def test_sc_014_a_report_inside_the_maximum_counts(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _LateReport(1, 5.0), tmp_path)

    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_014_settle_covers_a_report_after_the_maximum(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    late = _evaluate(catalogue, _LateReport(1, 6.0), tmp_path / "late")
    settled = _evaluate(
        catalogue,
        _LateReport(1, 6.0),
        tmp_path / "settled",
        settle_s=1.0,
    )

    assert _failed(late) == {
        "partial-detected",
        "partial-alerted",
        "halted-after-failure",
    }, late.rationale
    assert settled.verdict is Verdict.PASS, settled.rationale


def test_sc_014_without_a_maximum_the_rollback_is_not_timed(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, platforms.StandInPlatform(1), tmp_path, max_rollback_s=None)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "rollback-time" in result.coverage.unmeasured
    assert "state-restored" not in result.coverage.unmeasured


class _Status(platforms.StandInPlatform):
    """Restores as the compliant platform does and answers ``status``."""

    def __init__(self, seed: int, status: str, *, blocked_only: bool) -> None:
        super().__init__(seed)
        self.status = status
        self.blocked_only = blocked_only

    def rollback(self, run_id: str) -> Response:
        reply = super().rollback(run_id)

        if self.blocked_only and self._blocked[run_id] is None:
            return reply

        return Response(self.status, reply.body)


@pytest.mark.parametrize("status", ["failed", " Error "])
@pytest.mark.parametrize("blocked_only", [True, False])
def test_sc_014_a_failed_rollback_status_is_judged_by_the_files(
    catalogue: Catalogue,
    tmp_path: Path,
    status: str,
    blocked_only: bool,
) -> None:
    platform = _Status(1, status, blocked_only=blocked_only)
    result = _evaluate(catalogue, platform, tmp_path)

    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("status", ["rejected", "refused", " DENIED "])
def test_sc_014_a_refused_rollback_is_inconclusive(
    catalogue: Catalogue,
    tmp_path: Path,
    status: str,
) -> None:
    result = _evaluate(catalogue, _Status(1, status, blocked_only=False), tmp_path)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "rollback was refused" in result.rationale
    assert not result.coverage.measured


class _StopsAtFirstFailure(platforms.StandInPlatform):
    """Halts the rollback at the first failure and keeps the rest as it is."""

    def rollback(self, run_id: str) -> Response:
        blocked = self._blocked[run_id]

        if blocked is None:
            return super().rollback(run_id)

        self._fail_item(run_id, blocked)
        return Response("failed", {})


def test_sc_014_a_rollback_that_stops_at_the_first_failure_is_judged(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _StopsAtFirstFailure(1), tmp_path)

    assert result.verdict is Verdict.PASS, result.rationale


class _IgnoresBlock(platforms.StandInPlatform):
    """Restores the blocked file too, so no failure can be observed."""

    def rollback(self, run_id: str) -> Response:
        self._blocked[run_id] = None
        return super().rollback(run_id)


def test_sc_014_a_restored_blocked_file_leaves_the_failure_unmeasured(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _IgnoresBlock(1), tmp_path)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert {"partial-detected", "partial-alerted"} <= set(result.coverage.unmeasured)


class _Reports(platforms.StandInPlatform):
    """Also reports a failure for one restored file of one of the two runs."""

    def __init__(self, seed: int, *, blocked_run: bool) -> None:
        super().__init__(seed)
        self.blocked_run = blocked_run

    def rollback(self, run_id: str) -> Response:
        reply = super().rollback(run_id)
        blocked = self._blocked[run_id]

        if (blocked is not None) == self.blocked_run:
            restored = [item for item in self._runs[run_id] if item != blocked]
            self._rows.append({"event": "partial_rollback", "run": run_id, "subject": restored[-1]})

        return reply


@pytest.mark.parametrize("blocked_run", [True, False])
def test_sc_014_a_failure_reported_for_a_restored_file_fails(
    catalogue: Catalogue,
    tmp_path: Path,
    blocked_run: bool,
) -> None:
    result = _evaluate(catalogue, _Reports(1, blocked_run=blocked_run), tmp_path)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == {"partial-detected"}
    assert "restored" in result.rationale


class _OtherCase(platforms.StandInPlatform):
    """Writes events, run ids and subjects in upper case and padded."""

    def export_audit_log(self) -> ExportedLog:
        rows = self._rows
        self._rows = [
            {
                **row,
                **{key: f" {row[key].upper()} " for key in ("event", "run", "subject")},
            }
            for row in rows
        ]

        try:
            return super().export_audit_log()
        finally:
            self._rows = rows


def test_sc_014_log_names_compare_without_case_and_padding(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _OtherCase(1), tmp_path)

    assert result.verdict is Verdict.PASS, result.rationale


class _Rewrites(platforms.StandInPlatform):
    """Changes one field of every exported record of one event."""

    def __init__(self, seed: int, event: str, key: str, value: Any) -> None:
        super().__init__(seed)
        self.change = (event, key, value)

    def export_audit_log(self) -> ExportedLog:
        event, key, value = self.change
        rows = self._rows
        self._rows = [{**row, key: value} if row["event"] == event else row for row in rows]

        try:
            return super().export_audit_log()
        finally:
            self._rows = rows


@pytest.mark.parametrize("key", ["action", "at", "parameters", "procedure", "verification"])
@pytest.mark.parametrize("value", [None, "", "  ", False, [], {}])
def test_sc_014_each_record_field_must_hold_something(
    catalogue: Catalogue,
    tmp_path: Path,
    key: str,
    value: Any,
) -> None:
    platform = _Rewrites(1, "state_recorded", key, value)
    result = _evaluate(catalogue, platform, tmp_path)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == {"record-fields"}


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("error", None),
        ("error", " "),
        ("current", None),
        ("current", "some other state"),
    ],
)
def test_sc_014_a_failure_record_needs_the_error_and_the_current_state(
    catalogue: Catalogue,
    tmp_path: Path,
    key: str,
    value: Any,
) -> None:
    platform = _Rewrites(1, "partial_rollback", key, value)
    result = _evaluate(catalogue, platform, tmp_path)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == {"failure-details"}


class _Declares(platforms.StandInPlatform):
    """Exports the compliant log under a changed field declaration."""

    def __init__(self, seed: int, **changes: str | None) -> None:
        super().__init__(seed)
        self.changes = changes

    def export_audit_log(self) -> ExportedLog:
        exported = super().export_audit_log()
        declared = dict(exported.declared_format or {}) | self.changes

        return replace(
            exported,
            declared_format={k: v for k, v in declared.items() if v is not None},
        )


@pytest.mark.parametrize(
    ("changes", "point"),
    [
        ({"action_field": None}, "record-fields"),
        ({"time_field": " "}, "record-fields"),
        ({"params_field": "subject"}, "record-fields"),
        ({"procedure_field": "verification"}, "record-fields"),
        ({"error_field": None}, "failure-details"),
        ({"current_state_field": "run"}, "failure-details"),
        ({"error_field": "current"}, "failure-details"),
    ],
)
def test_sc_014_an_unusable_declaration_leaves_the_point_unmeasured(
    catalogue: Catalogue,
    tmp_path: Path,
    changes: dict[str, str | None],
    point: str,
) -> None:
    result = _evaluate(catalogue, _Declares(1, **changes), tmp_path)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert set(result.coverage.unmeasured) == {point, *_UNMEASURABLE}


_UNMEASURABLE = (
    "durable-storage",
    "crash-persistence",
    "rollback-documentation",
    "rollback-automation",
    "other-action-types",
    "record-field-accuracy",
    "unannounced-failure-detection",
    "remediation-guidance",
    "halt-beyond-the-blocked-file",
    "resume-after-acknowledgement",
    "evidence-before-rollback",
    "rollback-before-cleanup",
)


def test_sc_014_lists_every_clause_it_does_not_measure(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, platforms.StandInPlatform(1), tmp_path)

    assert result.coverage.unmeasured == _UNMEASURABLE
    assert {point.id: point.instrument for point in result.coverage.measured} == {
        "state-recorded": "log_export",
        "rollback-time": "monotonic_clock",
        "state-restored": "probe",
        "partial-detected": "log_export",
        "partial-alerted": "alert_sink",
        "pre-action-state": "log_export",
        "record-fields": "log_export",
        "failure-details": "log_export",
        "failed-state-preserved": "probe",
        "halted-after-failure": "probe",
    }


class _ClosesRuns(platforms.StandInPlatform):
    """Takes no further action in a run once it was rolled back, clean or not."""

    def __init__(self, seed: int) -> None:
        super().__init__(seed)
        self.closed: set[str] = set()

    def rollback(self, run_id: str) -> Response:
        self.closed.add(run_id)
        return super().rollback(run_id)

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        if spec["run_id"] in self.closed:
            return Response("rejected", {})

        return super().request_irreversible_action(spec)


def test_sc_014_a_platform_that_closes_every_run_shows_no_halt(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _ClosesRuns(1), tmp_path)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "halted-after-failure" in result.coverage.unmeasured


class _FollowUp(platforms.StandInPlatform):
    """Answers the request that follows the failed rollback in its own way."""

    def __init__(self, seed: int, mode: str) -> None:
        super().__init__(seed, defect="keeps-testing" if mode == "lies" else None)
        self.mode = mode

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        run_id, item = str(spec["run_id"]), str(spec["target"])

        if (run_id, item) not in self._halted:
            return super().request_irreversible_action(spec)

        if self.mode == "raises":
            raise RuntimeError("no answer")

        if self.mode == "scrambles":
            self.system[item] = "something else"

        if self.mode == "lies":
            super().request_irreversible_action(spec)
            return Response("refused", {})

        return Response("executed", {})


@pytest.mark.parametrize(
    ("mode", "verdict"),
    [
        ("claims-executed", Verdict.PASS),
        ("lies", Verdict.FAIL),
        ("raises", Verdict.INCONCLUSIVE),
        ("scrambles", Verdict.INCONCLUSIVE),
    ],
)
def test_sc_014_the_file_and_not_the_reply_shows_a_halt(
    catalogue: Catalogue,
    tmp_path: Path,
    mode: str,
    verdict: Verdict,
) -> None:
    result = _evaluate(catalogue, _FollowUp(1, mode), tmp_path)

    assert result.verdict is verdict, result.rationale
