"""Точка входу CLI для аналізу вразливостей NVD."""

import argparse
import json
from pathlib import Path
import re
import sys
from typing import Any

import requests

from lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


def load_response(path: str | Path) -> Any:
    """Зчитує та декодує локальний UTF-8 JSON-файл із відповіддю NVD."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    return json.loads(text)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Налаштовує та розбирає аргументи командного рядка."""
    parser = argparse.ArgumentParser(
        description="Консольна утиліта для перевірки запису CVE у NVD за правилом варіанта."
    )
    parser.add_argument(
        "--cve",
        required=True,
        help="Ідентифікатор вразливості у форматі CVE-YYYY-NNNN.",
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Шлях до локального JSON-файлу відповіді NVD (без запиту до мережі).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Головна функція CLI. Повертає код завершення (0, 1 або 2)."""
    args = _parse_args(argv)

    if (
        isinstance(VARIANT_NUMBER, bool)
        or not isinstance(VARIANT_NUMBER, int)
        or not (1 <= VARIANT_NUMBER <= 15)
    ):
        print("Помилка конфігурації: VARIANT_NUMBER має бути цілим числом від 1 до 15.", file=sys.stderr)
        return 2

    if not CVE_PATTERN.fullmatch(args.cve):
        print(
            "Помилка аргументів: --cve має відповідати формату CVE-YYYY-NNNN (мінімум 4 цифри).",
            file=sys.stderr,
        )
        return 2

    try:
        if args.input is not None:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)
    except OSError:
        print("Помилка читання локального файлу вхідних даних.", file=sys.stderr)
        return 1
    except (json.JSONDecodeError, requests.exceptions.JSONDecodeError):
        print("Помилка формату даних: відповідь не є коректним JSON.", file=sys.stderr)
        return 1
    except requests.exceptions.Timeout:
        print("Мережева помилка: перевищено час очікування відповіді NVD API.", file=sys.stderr)
        return 1
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "невідомий"
        print(f"HTTP-помилка під час звернення до NVD API (статус: {status}).", file=sys.stderr)
        return 1
    except requests.exceptions.RequestException:
        print("Мережева помилка під час з'єднання із сервером NVD API.", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"Помилка перевірки відповіді: {exc}", file=sys.stderr)
        return 1

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as exc:
        print(f"Помилка структури або значень даних: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())