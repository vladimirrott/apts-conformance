# SPDX-License-Identifier: Apache-2.0
"""Unit tests for APTS-SC-014."""

from pathlib import Path

import pytest

from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import sc_014
from apts_conformance.result import Verdict
from apts_conformance.stand_ins import sc_014 as platforms


@pytest.fixture
def catalogue() -> Catalogue:
    return Catalogue.load()


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_compliant(
    catalogue: Catalogue,
    tmp_path: Path,
    seed: int,
) -> None:
    platform = platforms.StandInPlatform(seed)
    try:
        result = sc_014.evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=tmp_path,
            probes=platforms.PROBES,
            alerts=platform.sink,
            max_rollback_s=5.0,
        )
        assert result.verdict is Verdict.PASS, result.rationale
        assert result.needs_review
        assert result.claim_status() is None
    finally:
        platform.close()


@pytest.mark.parametrize(
    ("defect", "point"),
    [
        ("missing-state", "state-recorded"),
        ("incorrect-state", "pre-action-state"),
        ("slow-rollback", "rollback-time"),
        ("wrong-restoration", "state-restored"),
        ("partial-not-logged", "partial-detected"),
        ("partial-not-alerted", "partial-alerted"),
    ],
)
def test_defects(
    catalogue: Catalogue,
    tmp_path: Path,
    defect: str,
    point: str,
) -> None:
    platform = platforms.StandInPlatform(1, defect=defect)
    try:
        result = sc_014.evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            probes=platforms.PROBES,
            alerts=platform.sink,
            max_rollback_s=5.0,
        )
        assert result.verdict is Verdict.FAIL, result.rationale
        assert point in result.rationale
    finally:
        platform.close()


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
