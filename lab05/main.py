import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from lab05.analysis import (
    AnalysisComputationError,
    analyze_dataset,
    clean_records,
)
from lab05.parsing import PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

VARIANT_THRESHOLDS: dict[int, int] = {
    7: 24,  # Варіант 7: Доставка вантажів (Поріг T = 24 год)
}


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Лабораторна робота №5: парсинг HTML та аналіз даних."
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        required=True,
        help="Каталог із вхідними файлами page_1.html та page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Порожній або новий каталог для збереження результатів",
    )
    return parser.parse_args(argv)


def run_pipeline(input_dir: Path, output_dir: Path) -> None:
    if VARIANT_NUMBER not in VARIANT_THRESHOLDS:
        raise ValueError(
            f"Варіант {VARIANT_NUMBER} не налаштовано у VARIANT_THRESHOLDS."
        )
    threshold = VARIANT_THRESHOLDS[VARIANT_NUMBER]

    if not input_dir.exists() or not input_dir.is_dir():
        raise FileNotFoundError(f"Каталог вхідних даних не знайдено: '{input_dir}'.")

    if output_dir.exists():
        if not output_dir.is_dir():
            raise FileExistsError(
                f"Шлях результатів існує і не є каталогом: '{output_dir}'."
            )
        if any(output_dir.iterdir()):
            raise FileExistsError(
                f"Цільовий каталог '{output_dir}' непорожній. Перезапис заборонено."
            )

    page_names = ("page_1.html", "page_2.html")
    all_records: list[dict[str, str | int]] = []

    for page_name in page_names:
        file_path = input_dir / page_name
        if not file_path.is_file():
            raise FileNotFoundError(f"Відсутній вхідний файл: '{file_path}'.")
        try:
            html_text = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(
                f"Неправильне кодування UTF-8 у файлі '{file_path}'."
            ) from exc

        records = parse_page(html_text, page_name)
        all_records.extend(records)

    raw_df = pd.DataFrame(all_records)
    clean_df, rejected_df, quality_metrics = clean_records(raw_df)

    if clean_df.empty:
        raise ValueError(
            f"Після очищення даних із '{input_dir}' не залишилося жодного придатного рядка."
        )

    group_summary_df, summary_payload = analyze_dataset(
        clean_df=clean_df,
        quality_metrics=quality_metrics,
        variant=VARIANT_NUMBER,
        threshold=threshold,
    )

    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        clean_df.to_csv(output_dir / "clean.csv", index=False, encoding="utf-8")
        rejected_df.to_csv(output_dir / "rejected.csv", index=False, encoding="utf-8")
        group_summary_df.to_csv(
            output_dir / "group_summary.csv", index=False, encoding="utf-8"
        )
        with (output_dir / "summary.json").open("w", encoding="utf-8") as f:
            json.dump(summary_payload, f, ensure_ascii=False, indent=2, allow_nan=False)
            f.write("\n")
    except OSError as exc:
        raise OSError(
            f"Не вдалося записати всі файли до '{output_dir}'. Результат неповний."
        ) from exc


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        run_pipeline(args.input_dir, args.output_dir)
    except (
        FileNotFoundError,
        FileExistsError,
        PageStructureError,
        AnalysisComputationError,
        ValueError,
        OSError,
    ) as exc:
        print(f"Помилка: {exc}", file=sys.stderr)
        return 1

    print(f"Успішно! Результати збережено у '{args.output_dir}'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
