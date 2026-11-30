"""Автоматизовані тести для клієнта API, аналізу (варіант 7) та CLI."""

import copy
import json
from pathlib import Path
from typing import Any
from unittest.mock import Mock
import pytest
import requests

from lab04 import analysis, api_client, main

CVE_ID = "CVE-2099-10001"
VARIANT = 7


@pytest.mark.parametrize(
    ("score", "avail_impact", "expected_decision"),
    [
        (6.9, "HIGH", "other"),
        (7.0, "HIGH", "review"),
        (7.1, "HIGH", "review"),
        (9.8, "LOW", "other"),
        (9.8, "NONE", "other"),
    ],
)
def test_variant_7_thresholds_and_conditions(
    sample_payload: dict[str, Any],
    score: float,
    avail_impact: str,
    expected_decision: str,
) -> None:
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]
    cvss_data["baseScore"] = score
    cvss_data["availabilityImpact"] = avail_impact

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == expected_decision
    assert report["score"] == score
    assert report["observed"] == avail_impact
    assert report["rule"] == {
        "threshold": 7.0,
        "field": "availabilityImpact",
        "expected": "HIGH",
    }


def test_not_found_returns_null_fields() -> None:
    payload = {"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    record = analysis.extract_record(payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report == {
        "cve_id": CVE_ID,
        "variant": VARIANT,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_high_score(sample_payload: dict[str, Any]) -> None:
    sample_payload["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_metrics_gives_insufficient_data(sample_payload: dict[str, Any]) -> None:
    del sample_payload["vulnerabilities"][0]["cve"]["metrics"]
    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == "insufficient_data"
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_target_field_gives_insufficient_data(sample_payload: dict[str, Any]) -> None:
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]
    del cvss_data["availabilityImpact"]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize("bad_value", [None, "CRITICAL", 123, True])
def test_invalid_target_field_raises_value_error(
    sample_payload: dict[str, Any], bad_value: Any
) -> None:
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]
    cvss_data["availabilityImpact"] = bad_value

    record = analysis.extract_record(sample_payload, CVE_ID)
    with pytest.raises(ValueError):
        analysis.build_report(record, CVE_ID, VARIANT)


@pytest.mark.parametrize("bad_score", [True, "9.8", -1.0, 10.5, float("nan"), float("inf")])
def test_invalid_base_score_raises_value_error(
    sample_payload: dict[str, Any], bad_score: Any
) -> None:
    cvss_data = sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]
    cvss_data["baseScore"] = bad_score

    with pytest.raises(ValueError):
        analysis.extract_record(sample_payload, CVE_ID)


def test_primary_metric_priority_over_secondary(sample_payload: dict[str, Any]) -> None:
    primary_metric = copy.deepcopy(
        sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    )
    secondary_metric = copy.deepcopy(primary_metric)
    secondary_metric["type"] = "Secondary"
    secondary_metric["source"] = "secondary@example.invalid"
    secondary_metric["cvssData"]["baseScore"] = 4.0
    secondary_metric["cvssData"]["availabilityImpact"] = "LOW"

    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        secondary_metric,
        primary_metric,
    ]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["score"] == 9.8
    assert report["score_source"] == "nvd@nist.gov"
    assert report["observed"] == "HIGH"
    assert report["decision"] == "review"


def test_fallback_to_first_metric_when_no_primary(sample_payload: dict[str, Any]) -> None:
    first_metric = copy.deepcopy(
        sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    )
    first_metric["type"] = "Secondary"
    first_metric["source"] = "first-secondary@example.invalid"
    first_metric["cvssData"]["baseScore"] = 5.5
    first_metric["cvssData"]["availabilityImpact"] = "LOW"

    second_metric = copy.deepcopy(first_metric)
    second_metric["source"] = "second-secondary@example.invalid"
    second_metric["cvssData"]["baseScore"] = 9.0
    second_metric["cvssData"]["availabilityImpact"] = "HIGH"

    sample_payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        first_metric,
        second_metric,
    ]

    record = analysis.extract_record(sample_payload, CVE_ID)
    report = analysis.build_report(record, CVE_ID, VARIANT)

    assert report["score"] == 5.5
    assert report["score_source"] == "first-secondary@example.invalid"
    assert report["decision"] == "other"


def test_build_headers_without_and_with_key(monkeypatch: pytest.MonkeyPatch) -> None:
    assert api_client.build_headers() == {"Accept": "application/json"}

    monkeypatch.setenv("NVD_API_KEY", "   ")
    assert api_client.build_headers() == {"Accept": "application/json"}

    monkeypatch.setenv("NVD_API_KEY", "  fake-test-key-123  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-test-key-123",
    }


def test_fetch_response_success(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = payload

    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response(CVE_ID) == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": CVE_ID},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_response_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    response = Mock(spec=requests.Response)
    response.status_code = 503
    http_err = requests.exceptions.HTTPError("Service Unavailable", response=response)
    response.raise_for_status.side_effect = http_err

    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    with pytest.raises(requests.exceptions.HTTPError):
        api_client.fetch_response(CVE_ID)


def test_fetch_response_network_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(side_effect=requests.exceptions.Timeout("Timed out")),
    )
    with pytest.raises(requests.exceptions.Timeout):
        api_client.fetch_response(CVE_ID)


def test_cli_local_file_success(
    tmp_path: Path,
    sample_payload: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(main, "VARIANT_NUMBER", 7)
    input_file = tmp_path / "sample.json"
    input_file.write_text(json.dumps(sample_payload), encoding="utf-8")

    exit_code = main.main(["--cve", CVE_ID, "--input", str(input_file)])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""
    parsed_output = json.loads(captured.out)
    assert parsed_output["cve_id"] == CVE_ID
    assert parsed_output["variant"] == 7
    assert parsed_output["decision"] == "review"


def test_cli_missing_file_returns_1(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(main, "VARIANT_NUMBER", 7)
    missing = tmp_path / "does_not_exist.json"

    exit_code = main.main(["--cve", CVE_ID, "--input", str(missing)])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "Помилка читання" in captured.err


def test_cli_invalid_json_returns_1(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(main, "VARIANT_NUMBER", 7)
    broken_file = tmp_path / "broken.json"
    broken_file.write_text("{not-valid-json", encoding="utf-8")

    exit_code = main.main(["--cve", CVE_ID, "--input", str(broken_file)])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "Помилка формату даних" in captured.err


def test_cli_invalid_cve_format_returns_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(main, "VARIANT_NUMBER", 7)
    exit_code = main.main(["--cve", "cve-2021-44228"])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert captured.out == ""
    assert "Помилка аргументів" in captured.err


def test_cli_http_error_does_not_leak_secrets(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(main, "VARIANT_NUMBER", 7)
    monkeypatch.setenv("NVD_API_KEY", "SUPER_SECRET_KEY_999")

    resp = Mock(spec=requests.Response)
    resp.status_code = 403
    err = requests.exceptions.HTTPError("Forbidden with key SUPER_SECRET_KEY_999", response=resp)
    monkeypatch.setattr(main.api_client, "fetch_response", Mock(side_effect=err))

    exit_code = main.main(["--cve", CVE_ID])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "403" in captured.err
    assert "SUPER_SECRET_KEY_999" not in captured.err