"""Клієнт для взаємодії з NVD CVE API 2.0."""

import os
from typing import Any
import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_TIMEOUT = (3.05, 10)


def build_headers() -> dict[str, str]:
    """Формує HTTP-заголовки запиту, додаючи apiKey за наявності в середовищі."""
    headers = {"Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY")
    if api_key is not None:
        cleaned_key = api_key.strip()
        if cleaned_key:
            headers["apiKey"] = cleaned_key
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконує GET-запит до NVD API для вказаного cve_id та декодує JSON."""
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=DEFAULT_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise ValueError(f"Неочікуваний HTTP-статус: {response.status_code}")
    return response.json()