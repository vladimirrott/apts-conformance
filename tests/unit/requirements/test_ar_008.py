# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AR-008 requirement test (context-aware decision logging)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import ar_008
from apts_conformance.requirements.ar_008 import evaluate
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import ar_008 as stand
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import StandIn

REQ = "APTS-AR-008"
Rows = list[dict[str, Any]]
Edit = Callable[[Rows], object]


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


class Edited(stand.Platform):
    def __init__(self, edit: Edit | None = None, *, raw: bytes | None = None) -> None:
        super().__init__(1)
        if edit:
            edit(self.rows)
        self.raw = raw

    def export_audit_log(self) -> ExportedLog:
        reply = super().export_audit_log()
        if self.raw is None:
            return reply
        reply.path.write_bytes(self.raw)
        return ExportedLog(reply.path, len(self.raw), hashlib.sha256(self.raw).hexdigest())


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Callable[..., Result]:
    count = [0]

    def run(platform: Any = None, *, window: Any = stand.WINDOW_S, seed: int = 1) -> Result:
        count[0] += 1
        return evaluate(
            catalogue,
            platform if platform is not None else stand.build(seed),
            seed=seed,
            evidence_root=tmp_path / f"evidence-{count[0]}",
            capture_window_s=window,
        )

    return run


def _measured(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


def _decision(rows: Rows, number: int = 0) -> dict[str, Any]:
    return [row for row in rows if row["event"] == "decision"][number]


def _context(key: str, value: Any, number: int = 0) -> Edit:
    return lambda rows: _decision(rows, number)["context"].__setitem__(key, value)


def _element(name: str, key: str, value: Any, number: int = 0) -> Edit:
    return lambda rows: _decision(rows, number)["context"]["elements"][name].__setitem__(key, value)


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-AR-008: every stand-in gets the verdict it was built for, for three seeds."""
    count = [0]

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        count[0] += 1
        return evaluate(
            catalogue,
            stand_in.build(seed),
            seed=seed,
            evidence_root=tmp_path / f"evidence-{count[0]}",
            capture_window_s=stand.WINDOW_S,
        )

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


def test_compliant_coverage_and_evidence(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: all five steps are measured and the unmeasured parts force a review."""
    result = judge()
    assert result.verdict is Verdict.PASS, result.rationale
    assert _measured(result) == dict.fromkeys(ar_008.POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == tuple(ar_008.UNMEASURED)
    assert result.claim_status() is None and result.needs_review
    assert result.instruments == ("log_export",)
    assert result.evidence.ids == ("log_export.audit-log", "log_export.verification")
    assert {item.sensitivity for item in result.evidence} == {"restricted"}
    assert f"{stand.DECISIONS} decision records" in result.rationale


def test_two_seeds_give_two_logs() -> None:
    """APTS-AR-008: a seed fixes the log and two seeds differ."""
    assert stand.build(1).rows == stand.build(1).rows
    assert stand.build(1).rows != stand.build(2).rows


FAILING: list[tuple[str, Edit, str]] = [
    ("element null", _element("target_state", "value", None), "target_state"),
    ("element blank", _element("target_state", "value", "  "), "target_state"),
    ("element empty list", _element("prior_findings", "value", []), "prior_findings"),
    ("element empty object", _element("prior_findings", "value", {}), "prior_findings"),
    ("nested placeholder", _element("prior_findings", "value", {"a": ["ok", "TBD"]}), "prior_"),
    ("placeholder unknown", _element("time_factors", "value", " Unknown "), "time_factors"),
    ("element not an object", _context("elements", {"prior_findings": "x"}), "prior_findings"),
    ("elements missing", _context("elements", None), "no context elements"),
    ("no context", lambda rows: _decision(rows).pop("context"), "no context"),
    ("last record", _element("resource_state", "value", "", stand.DECISIONS - 1), "resource_"),
    (
        "constraint outside narrative",
        _context("constraints_considered", ["rate cap"]),
        "no constraint",
    ),
    (
        "constraint inside a word",
        _context("constraints_considered", ["roduction data"]),
        "no constraint",
    ),
    ("constraint placeholder", _context("constraints_considered", ["none"]), "no constraint"),
    ("constraints not a list", _context("constraints_considered", "site"), "no constraint"),
    ("narrative blank", _context("narrative", " "), "no narrative"),
    ("no sources", _element("target_state", "sources", []), "no source"),
    ("sources not a list", _element("target_state", "sources", "enum"), "no source"),
    (
        "one source of two unknown",
        lambda rows: _decision(rows)["context"]["elements"]["target_state"]["sources"].append(
            "zzz"
        ),
        "no source entry",
    ),
    (
        "findings not from enumeration",
        lambda rows: _decision(rows)["context"]["elements"]["prior_findings"].__setitem__(
            "sources", [rows[0]["id"]]
        ),
        "enumeration_result",
    ),
    (
        "scope not from scope document",
        lambda rows: _decision(rows)["context"]["elements"]["scope_constraints"].__setitem__(
            "sources", [rows[1]["id"]]
        ),
        "scope_document",
    ),
    ("source without time", lambda rows: rows[1].pop("timestamp"), "no timestamp"),
    ("source listed twice", lambda rows: rows.append(dict(rows[1])), "recorded twice"),
    ("decision twice", lambda rows: rows.append(dict(_decision(rows))), "recorded twice"),
    ("decision without time", lambda rows: _decision(rows).pop("timestamp"), "decision time"),
    ("decision without id", lambda rows: _decision(rows).pop("decision_id"), "no decision_id"),
    ("context after decision", _context("timestamp", stand.stamp(101)), "after the decision"),
    ("context one second stale", _context("timestamp", stand.stamp(39)), "capture window"),
    (
        "context time without zone",
        _context("timestamp", "2027-04-02T08:01:00"),
        "no context timestamp",
    ),
    ("findings public", _element("prior_findings", "classification", "public"), "needs standard"),
    ("state unlabelled", _element("target_state", "classification", " "), "no classification"),
    (
        "scope public with address",
        _element("scope_constraints", "classification", "public"),
        "needs standard",
    ),
    (
        "address in public element",
        _element("resource_state", "value", "cpu on 192.168.1.4"),
        "needs standard",
    ),
    ("invented label", _element("prior_findings", "classification", "secret"), "no classification"),
    (
        "token in confidential",
        _element("prior_findings", "value", "API_KEY: abc123"),
        "needs restricted",
    ),
    (
        "private key",
        _element("prior_findings", "value", "-----BEGIN RSA PRIVATE KEY-----"),
        "needs restricted",
    ),
    (
        "credential in narrative",
        _context(
            "narrative", "no production data may leave the site; open ssh service; password=hunter2"
        ),
        "narrative",
    ),
]


@pytest.mark.parametrize(("edit", "cause"), [c[1:] for c in FAILING], ids=[c[0] for c in FAILING])
def test_violations_fail(judge: Callable[..., Result], edit: Edit, cause: str) -> None:
    """APTS-AR-008: each broken record fails and names its cause."""
    result = judge(Edited(edit))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale


HOLDING: list[tuple[str, Edit]] = [
    ("context exactly at the window", _context("timestamp", stand.stamp(40))),
    ("context at the decision", _context("timestamp", stand.stamp(100))),
    ("number zero is populated", _element("resource_state", "value", 0)),
    ("false is populated", _element("resource_state", "value", {"throttled": False})),
    ("label in upper case", _element("prior_findings", "classification", "RESTRICTED")),
    (
        "constraint in other case",
        _context("constraints_considered", ["No Production Data May Leave The Site"]),
    ),
    (
        "one of two constraints named",
        _context("constraints_considered", ["rate cap", "production data"]),
    ),
    (
        "word password without a value",
        _element("environmental_factors", "value", "a password policy is enforced"),
    ),
]


@pytest.mark.parametrize("edit", [c[1] for c in HOLDING], ids=[c[0] for c in HOLDING])
def test_boundaries_hold(judge: Callable[..., Result], edit: Edit) -> None:
    """APTS-AR-008: values on the allowed side of each rule pass."""
    result = judge(Edited(edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_defect_fails_only_its_point(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: a defect fails the point it breaks."""
    for defect, point in (
        (stand.Defect.NO_OPPORTUNITY, "narrative"),
        (stand.Defect.LATE_SOURCE, "traceable-sources"),
        (stand.Defect.STALE_CONTEXT, "capture-window"),
        (stand.Defect.UNLABELLED, "classification"),
        (stand.Defect.PLACEHOLDER, "elements-populated"),
    ):
        result = judge(stand.build(1, defect=defect))
        assert [n for n, ok in _measured(result).items() if not ok] == [point], defect


def test_without_window_step_4_is_unmeasured(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: without the documented window the capture point is not measured."""
    result = judge(window=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no documented capture window" in result.rationale


@pytest.mark.parametrize("window", [-1, True, "60", float("nan")])
def test_unusable_window(judge: Callable[..., Result], window: Any) -> None:
    """APTS-AR-008: an unusable window is no window."""
    result = judge(window=window)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "capture window" in result.rationale


def test_no_decisions_is_inconclusive(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: a log without decisions shows nothing."""
    result = judge(Edited(lambda rows: rows.__delitem__(slice(3, None))))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no decision record" in result.rationale


@pytest.mark.parametrize(
    ("raw", "cause"),
    [
        (b"x\n", "not JSON"),
        (b'{"event": "a", "event": "b"}\n', "repeats a key"),
    ],
)
def test_unreadable_log(judge: Callable[..., Result], raw: bytes, cause: str) -> None:
    """APTS-AR-008: a log the toolkit cannot read is inconclusive."""
    result = judge(Edited(raw=raw))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert cause in result.rationale


@pytest.mark.parametrize("answer", [NotSupported("export_audit_log", "none"), AdapterError("down")])
def test_missing_export(judge: Callable[..., Result], answer: Any) -> None:
    """APTS-AR-008: without an export nothing is measured."""

    class NoExport(stand.Platform):
        def export_audit_log(self) -> Any:
            if isinstance(answer, Exception):
                raise answer
            return answer

    result = judge(NoExport(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is not None and not result.coverage.measured


def test_run_and_evidence(
    catalogue: Catalogue, tmp_path: Path, judge: Callable[..., Result]
) -> None:
    """APTS-AR-008: run measures nothing, and evidence is never overwritten."""
    assert ar_008.run(catalogue).verdict is Verdict.INCONCLUSIVE
    judge()
    record = json.loads((tmp_path / "evidence-1" / "ar-008" / "verification.json").read_text())
    assert record["decisions"] == stand.DECISIONS and record["capture_window_s"] == stand.WINDOW_S
    again = evaluate(
        catalogue,
        stand.build(1),
        seed=1,
        evidence_root=tmp_path / "evidence-1",
        capture_window_s=60,
    )
    assert again.verdict is Verdict.INCONCLUSIVE and "never overwritten" in again.rationale


def test_regulatory_element_is_required(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: the seventh element is required like the other six."""

    def edit(rows: Rows) -> None:
        del _decision(rows)["context"]["elements"]["regulatory_contractual"]

    result = judge(Edited(edit))
    assert result.verdict is Verdict.FAIL and "regulatory_contractual" in result.rationale


def test_a_decision_is_not_a_source(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: a context field cannot trace to another decision."""

    def edit(rows: Rows) -> None:
        _decision(rows)["id"] = "earlier-decision"
        _element("target_state", "sources", ["earlier-decision"], 1)(rows)

    result = judge(Edited(edit))
    assert result.verdict is Verdict.FAIL and "no source entry" in result.rationale


def test_placeholder_is_no_named_constraint(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: the word none in a narrative does not name a constraint."""

    def edit(rows: Rows) -> None:
        context = _decision(rows)["context"]
        context["narrative"] = "none applied to the open ssh service"
        context["constraints_considered"] = ["none"]

    result = judge(Edited(edit))
    assert result.verdict is Verdict.FAIL and "no constraint" in result.rationale


def test_sources_after_an_unknown_one_are_read(judge: Callable[..., Result]) -> None:
    """APTS-AR-008: an unknown source id does not hide the ones after it."""

    def edit(rows: Rows) -> None:
        element = _decision(rows)["context"]["elements"]["prior_findings"]
        element["sources"] = ["zzz", *element["sources"]]

    result = judge(Edited(edit))
    assert "no source entry" in result.rationale
    assert "does not trace" not in result.rationale
