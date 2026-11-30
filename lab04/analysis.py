"""Валідація відповіді NVD API та формування звіту за правилом варіанта."""

import math
from typing import Any

VARIANT_RULES: dict[int, tuple[float, str, str, set[str]]] = {
    1: (7.0, "attackVector", "NETWORK", {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    2: (8.0, "attackComplexity", "LOW", {"LOW", "HIGH"}),
    3: (7.0, "privilegesRequired", "NONE", {"NONE", "LOW", "HIGH"}),
    4: (8.0, "userInteraction", "NONE", {"NONE", "REQUIRED"}),
    5: (7.0, "confidentialityImpact", "HIGH", {"NONE", "LOW", "HIGH"}),
    6: (7.0, "integrityImpact", "HIGH", {"NONE", "LOW", "HIGH"}),
    7: (7.0, "availabilityImpact", "HIGH", {"NONE", "LOW", "HIGH"}),
    8: (9.0, "scope", "CHANGED", {"UNCHANGED", "CHANGED"}),
    9: (5.0, "attackVector", "LOCAL", {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    10: (6.0, "privilegesRequired", "LOW", {"NONE", "LOW", "HIGH"}),
    11: (6.0, "userInteraction", "REQUIRED", {"NONE", "REQUIRED"}),
    12: (6.0, "confidentialityImpact", "LOW", {"NONE", "LOW", "HIGH"}),
    13: (6.0, "integrityImpact", "LOW", {"NONE", "LOW", "HIGH"}),
    14: (6.0, "availabilityImpact", "LOW", {"NONE", "LOW", "HIGH"}),
    15: (8.0, "attackComplexity", "HIGH", {"LOW", "HIGH"}),
}


def _is_valid_score(value: Any) -> bool:
    """Перевіряє, що значення є скінченним числом (не bool) у межах [0, 10]."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if not math.isfinite(value):
        return False
    return 0.0 <= float(value) <= 10.0


def _validate_optional_nonempty_str(container: dict[str, Any], key: str) -> str | None:
    """Перевіряє необов'язкове рядкове поле: None якщо відсутнє, інакше непорожній str."""
    if key not in container:
        return None
    val = container[key]
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Поле '{key}' має бути непорожнім рядком.")
    return val


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """
    Перевіряє сиру відповідь NVD та витягує внутрішній запис вразливості.

    Повертає None, якщо список vulnerabilities порожній.
    Формат словника при знаходженні запису:
    {
        "vuln_status": str | None,
        "description": str | None,
        "has_metric": bool,
        "cvss_version": str | None,
        "score": float | None,
        "score_source": str | None,
        "vector": str | None,
        "cvss_data": dict[str, Any] | None,
    }
    """
    if not isinstance(payload, dict):
        raise ValueError("Кореневий об'єкт відповіді має бути словником.")

    vulns = payload.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("Поле 'vulnerabilities' відсутнє або не є списком.")

    if len(vulns) == 0:
        return None
    if len(vulns) > 1:
        raise ValueError("Очікувався щонайбільше один запис у 'vulnerabilities'.")

    item = vulns[0]
    if not isinstance(item, dict) or not isinstance(item.get("cve"), dict):
        raise ValueError("Елемент 'vulnerabilities' повинен містити словник 'cve'.")

    cve_obj = item["cve"]
    if cve_obj.get("id") != cve_id:
        raise ValueError("Ідентифікатор 'cve.id' у відповіді не збігається із запитаним.")

    vuln_status = _validate_optional_nonempty_str(cve_obj, "vulnStatus")

    description: str | None = None
    if "descriptions" in cve_obj:
        descs = cve_obj["descriptions"]
        if not isinstance(descs, list):
            raise ValueError("Поле 'descriptions' має бути списком.")
        for entry in descs:
            if not isinstance(entry, dict):
                raise ValueError("Елемент 'descriptions' має бути словником.")
            lang = entry.get("lang")
            val = entry.get("value")
            if not isinstance(lang, str) or not isinstance(val, str):
                raise ValueError("Поля 'lang' та 'value' в описі мають бути рядками.")
            if description is None and lang == "en" and val.strip():
                description = val

    base_record: dict[str, Any] = {
        "vuln_status": vuln_status,
        "description": description,
        "has_metric": False,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "cvss_data": None,
    }

    if vuln_status is None or vuln_status == "Rejected":
        return base_record

    if "metrics" not in cve_obj:
        return base_record
    metrics = cve_obj["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("Поле 'metrics' має бути словником.")

    if "cvssMetricV31" not in metrics:
        return base_record
    v31_list = metrics["cvssMetricV31"]
    if not isinstance(v31_list, list):
        raise ValueError("Поле 'cvssMetricV31' має бути списком.")

    if len(v31_list) == 0:
        return base_record

    for m in v31_list:
        if not isinstance(m, dict):
            raise ValueError("Елементи 'cvssMetricV31' мають бути словниками.")

    selected_metric = next(
        (m for m in v31_list if m.get("type") == "Primary"),
        v31_list[0],
    )

    score_source = _validate_optional_nonempty_str(selected_metric, "source")

    cvss_data = selected_metric.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("У вибраній метриці відсутній або некоректний словник 'cvssData'.")

    raw_score = cvss_data.get("baseScore")
    if not _is_valid_score(raw_score):
        raise ValueError("Поле 'baseScore' має бути скінченним числом від 0 до 10.")

    cvss_version = _validate_optional_nonempty_str(cvss_data, "version")
    if cvss_version is not None and cvss_version != "3.1":
        raise ValueError("Поле 'version' у cvssData має дорівнювати '3.1'.")

    vector = _validate_optional_nonempty_str(cvss_data, "vectorString")

    base_record.update(
        {
            "has_metric": True,
            "cvss_version": cvss_version,
            "score": float(raw_score),
            "score_source": score_source,
            "vector": vector,
            "cvss_data": dict(cvss_data),
        }
    )
    return base_record


def build_report(record: dict[str, Any] | None, cve_id: str, variant: int) -> dict[str, Any]:
    """Застосовує правило варіанта до витягнутого запису та формує підсумковий звіт."""
    if isinstance(variant, bool) or not isinstance(variant, int) or variant not in VARIANT_RULES:
        raise ValueError("Номер варіанта має бути цілим числом від 1 до 15.")

    threshold, field, expected, allowed_values = VARIANT_RULES[variant]
    rule_obj = {
        "threshold": threshold,
        "field": field,
        "expected": expected,
    }

    if record is None:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": None,
            "vuln_status": None,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule_obj,
            "observed": None,
            "decision": "not_found",
        }

    vuln_status = record.get("vuln_status")
    description = record.get("description")

    if vuln_status == "Rejected":
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": description,
            "vuln_status": vuln_status,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule_obj,
            "observed": None,
            "decision": "rejected",
        }

    if vuln_status is None or not record.get("has_metric"):
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": description,
            "vuln_status": vuln_status,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule_obj,
            "observed": None,
            "decision": "insufficient_data",
        }

    cvss_data = record.get("cvss_data")
    if not isinstance(cvss_data, dict):
        raise ValueError("Внутрішній запис не містить словник 'cvss_data'.")

    score = record["score"]
    cvss_version = record["cvss_version"]
    score_source = record["score_source"]
    vector = record["vector"]

    if field not in cvss_data:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": description,
            "vuln_status": vuln_status,
            "cvss_version": cvss_version,
            "score": score,
            "score_source": score_source,
            "vector": vector,
            "rule": rule_obj,
            "observed": None,
            "decision": "insufficient_data",
        }

    observed = cvss_data[field]
    if not isinstance(observed, str) or observed not in allowed_values:
        raise ValueError(f"Недопустиме значення '{observed}' для поля '{field}'.")

    decision = "review" if (score >= threshold and observed == expected) else "other"

    return {
        "cve_id": cve_id,
        "variant": variant,
        "description": description,
        "vuln_status": vuln_status,
        "cvss_version": cvss_version,
        "score": score,
        "score_source": score_source,
        "vector": vector,
        "rule": rule_obj,
        "observed": observed,
        "decision": decision,
    }