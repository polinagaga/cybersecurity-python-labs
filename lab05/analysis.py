import math
import re
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import pearsonr

ALLOWED_GROUPS = ("group-1", "group-2", "group-3", "group-4")
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MISSING_Y_TOKENS = {"", "-", "—", "–", "none", "null", "na", "n/a"}


class AnalysisComputationError(RuntimeError):
    """Помилка числових обчислень (NaN або нескінченність)."""


def _parse_non_negative_float(raw_value: str) -> float | None:
    text = raw_value.strip().replace(",", ".")
    if not text:
        return None
    try:
        num = float(text)
    except ValueError:
        return None
    if not math.isfinite(num) or num < 0:
        return None
    return num


def _is_valid_date(date_str: str) -> bool:
    if not DATE_PATTERN.match(date_str):
        return False
    parsed = pd.to_datetime(date_str, format="%Y-%m-%d", errors="coerce")
    return not pd.isna(parsed)


def _validate_row(row: pd.Series) -> tuple[bool, str, float | None, float | None]:
    record_id = str(row["record_id"]).strip()
    if not record_id:
        return False, "Порожній або відсутній record_id", None, None

    observed_at = str(row["observed_at"]).strip()
    if not _is_valid_date(observed_at):
        return False, f"Некоректна дата observed_at: '{observed_at}'", None, None

    group = str(row["group"]).strip()
    if group not in ALLOWED_GROUPS:
        return False, f"Неприпустиме значення group: '{group}'", None, None

    x_raw = str(row["x"]).strip()
    x_num = _parse_non_negative_float(x_raw)
    if x_num is None:
        return False, f"Некоректне значення x: '{x_raw}'", None, None

    y_raw = str(row["y"]).strip()
    if y_raw.lower() in MISSING_Y_TOKENS:
        y_num = None
    else:
        y_num = _parse_non_negative_float(y_raw)
        if y_num is None:
            return False, f"Некоректне значення y: '{y_raw}'", None, None

    return True, "", x_num, y_num


def clean_records(
    raw_df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:
    """Очищує первинну таблицю та повертає (clean_df, rejected_df, quality_metrics)."""
    raw_columns = [
        "source_file",
        "card_index",
        "record_id",
        "observed_at",
        "group",
        "x",
        "y",
    ]
    if raw_df.empty:
        empty_clean = pd.DataFrame(columns=raw_columns)
        empty_rejected = pd.DataFrame(columns=[*raw_columns, "reason"])
        metrics = {
            "raw_count": 0,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 0,
            "missing_y_count": 0,
        }
        return empty_clean, empty_rejected, metrics

    valid_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []

    for _, row in raw_df.iterrows():
        is_valid, reason, x_num, y_num = _validate_row(row)
        if not is_valid:
            rej = {col: row[col] for col in raw_columns}
            rej["reason"] = reason
            rejected_rows.append(rej)
        else:
            valid_rows.append(
                {
                    "source_file": str(row["source_file"]),
                    "card_index": int(row["card_index"]),
                    "record_id": str(row["record_id"]).strip(),
                    "observed_at": str(row["observed_at"]).strip(),
                    "group": str(row["group"]).strip(),
                    "x": float(x_num),  # type: ignore[arg-type]
                    "y": float(y_num) if y_num is not None else np.nan,
                }
            )

    rejected_df = pd.DataFrame(rejected_rows, columns=[*raw_columns, "reason"])
    valid_df = pd.DataFrame(valid_rows, columns=raw_columns)

    before_dedup = len(valid_df)
    clean_df = valid_df.drop_duplicates(subset=["record_id"], keep="first").reset_index(
        drop=True
    )
    duplicate_count = before_dedup - len(clean_df)

    raw_count = len(raw_df)
    rejected_count = len(rejected_df)
    clean_count = len(clean_df)
    missing_y_count = int(clean_df["y"].isna().sum()) if clean_count > 0 else 0

    assert raw_count == rejected_count + duplicate_count + clean_count

    metrics = {
        "raw_count": int(raw_count),
        "rejected_count": int(rejected_count),
        "duplicate_count": int(duplicate_count),
        "clean_count": int(clean_count),
        "missing_y_count": int(missing_y_count),
    }
    return clean_df, rejected_df, metrics


def build_group_summary(clean_df: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Будує зведення за групами згідно із завданням 3."""
    summary_cols = [
        "group",
        "rows",
        "known_y",
        "missing_y",
        "mean_y",
        "median_y",
        "above_count",
    ]
    if clean_df.empty:
        return pd.DataFrame(columns=summary_cols)

    rows_data: list[dict[str, Any]] = []
    for group_name, grp in clean_df.groupby("group", sort=True):
        total_rows = len(grp)
        known_series = grp["y"].dropna()
        known_count = len(known_series)
        missing_count = total_rows - known_count

        if known_count > 0:
            mean_val: float | None = float(known_series.mean())
            median_val: float | None = float(known_series.median())
            above_cnt = int((known_series >= threshold).sum())
        else:
            mean_val = None
            median_val = None
            above_cnt = 0

        rows_data.append(
            {
                "group": str(group_name),
                "rows": total_rows,
                "known_y": known_count,
                "missing_y": missing_count,
                "mean_y": mean_val,
                "median_y": median_val,
                "above_count": above_cnt,
            }
        )

    summary_df = pd.DataFrame(rows_data, columns=summary_cols)
    return summary_df.sort_values("group", ascending=True).reset_index(drop=True)


def compute_numpy_summary(clean_df: pd.DataFrame) -> dict[str, float | None]:
    """Обчислює середнє та стандартне відхилення (ddof=0) для всіх відомих y."""
    known_y = clean_df["y"].dropna().to_numpy(dtype=float)
    if known_y.size == 0:
        return {"mean_y": None, "std_y": None}

    if not np.all(np.isfinite(known_y)):
        raise AnalysisComputationError("Виявлено нескінченні значення у стовпці y.")

    mean_val = float(np.mean(known_y))
    std_val = float(np.std(known_y, ddof=0))

    if not (math.isfinite(mean_val) and math.isfinite(std_val)):
        raise AnalysisComputationError(
            "Помилка обчислення mean_y або std_y (NaN або нескінченність)."
        )

    return {"mean_y": mean_val, "std_y": std_val}


def _compute_pair_correlation(df_subset: pd.DataFrame) -> dict[str, Any]:
    paired = df_subset[df_subset["x"].notna() & df_subset["y"].notna()]
    pairs_count = len(paired)

    if pairs_count < 3:
        return {"pairs": pairs_count, "r": None, "status": "insufficient_data"}

    x_arr = paired["x"].to_numpy(dtype=float)
    y_arr = paired["y"].to_numpy(dtype=float)

    if np.ptp(x_arr) == 0 or np.ptp(y_arr) == 0:
        return {"pairs": pairs_count, "r": None, "status": "constant_input"}

    res = pearsonr(x_arr, y_arr)
    r_val = float(res.statistic)
    if not math.isfinite(r_val):
        raise AnalysisComputationError(
            "pearsonr повернув нескінченне або невизначене значення."
        )

    return {"pairs": pairs_count, "r": r_val, "status": "ok"}


def analyze_dataset(
    clean_df: pd.DataFrame,
    quality_metrics: dict[str, int],
    variant: int,
    threshold: float,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Виконує повний аналіз чистої таблиці та формує групове зведення і словник для JSON."""
    group_summary_df = build_group_summary(clean_df, float(threshold))
    numpy_summary = compute_numpy_summary(clean_df)

    overall_corr = _compute_pair_correlation(clean_df)
    by_group_corr: dict[str, dict[str, Any]] = {}
    for group_name, grp in clean_df.groupby("group", sort=True):
        by_group_corr[str(group_name)] = _compute_pair_correlation(grp)

    summary_payload: dict[str, Any] = {
        "variant": int(variant),
        "threshold": threshold,
        "quality": quality_metrics,
        "numpy_summary": numpy_summary,
        "correlation": {
            "overall": overall_corr,
            "by_group": by_group_corr,
        },
    }
    return group_summary_df, summary_payload
