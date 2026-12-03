import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from tools.make import contract, scanners

SAFE, ATTACK = contract.LEVELS
STATUS = {"job_id": "1-testssl", "state": "completed", "updated_at": "2026-12-03T10:00:00Z"}
FINDINGS = [
    {"scanner": "testssl", "rule_id": "tls1", "host": "testtarget", "title": "TLS 1.0 offered"},
    {"scanner": "testssl", "rule_id": "tls1_1", "host": "testtarget", "title": "TLS 1.1 offered"},
]


def test_contract_compares_expected_rules() -> None:
    status = contract.parse_status(json.dumps(STATUS))
    rules = contract.parse_rules(json.dumps(FINDINGS))
    assert contract.compare(["tls1", "tls1_1"], status, rules) == []

    [missing] = contract.compare(["tls1", "heartbleed"], status, rules)
    assert "heartbleed" in missing

    failed = contract.parse_status(
        json.dumps({**STATUS, "state": "failed", "error": "testssl exited with 1"})
    )
    [problem] = contract.compare(["tls1"], failed, rules)
    assert "failed" in problem
    assert "testssl exited with 1" in problem


def test_parse_rules_reads_no_findings_as_none() -> None:
    # The runner writes a scan that found nothing as JSON null, Go's nil slice.
    assert contract.parse_rules("null") == frozenset()
    assert contract.parse_rules("[]") == frozenset()


@pytest.mark.parametrize(
    "doc",
    ["", "{}", '[{"title": "no rule id"}]', '[{"rule_id": 7}]', "[1]"],
)
def test_parse_rules_rejects_a_document_that_is_not_findings(doc: str) -> None:
    with pytest.raises(ValueError, match="findings"):
        contract.parse_rules(doc)


@pytest.mark.parametrize(
    "doc", ["", "[]", '{"state": "completed"}', '{"job_id": "1-testssl", "state": 1}']
)
def test_parse_status_rejects_a_document_that_is_not_a_status(doc: str) -> None:
    with pytest.raises(ValueError, match="status"):
        contract.parse_status(doc)


def test_job_and_scope_documents_follow_the_contract() -> None:
    now = datetime(2026, 12, 3, 10, 0, 0, tzinfo=UTC)
    job = json.loads(contract.job_document("nuclei", ATTACK, now))
    assert job == {
        "id": "2-nuclei",
        "scan_id": 2,
        "scanner": "nuclei",
        "level": "attack",
        "urls": ["https://testtarget/"],
        "proxy": "http://outrider-egress:3128",
        "deadline": "2026-12-03T10:40:00+00:00",
        "rate": job["rate"],
    }
    assert set(job["rate"]) == {"requests_per_second", "concurrency"}
    assert json.loads(contract.scope_document(SAFE)) == {
        "scan_id": 1,
        "hosts": ["testtarget"],
        "ports": [80, 443],
        "allow_oob": False,
        "https_only": False,
    }
    assert json.loads(contract.scope_document(ATTACK))["allow_oob"] is True


def test_load_expectations_reads_both_levels(tmp_path: Path) -> None:
    path = tmp_path / scanners.DIR / "nuclei" / contract.EXPECT_FILE
    path.parent.mkdir(parents=True)
    path.write_text('[safe]\nrules = ["a"]\n\n[attack]\nrules = ["a", "b"]\n', encoding="utf-8")
    assert contract.load_expectations(tmp_path, "nuclei") == {"safe": ("a",), "attack": ("a", "b")}

    path.write_text('[safe]\nrules = ["a"]\n', encoding="utf-8")
    with pytest.raises(ValueError, match=r"\[attack\]"):
        contract.load_expectations(tmp_path, "nuclei")
