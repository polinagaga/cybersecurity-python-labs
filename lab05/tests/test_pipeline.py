import pandas as pd
import pytest

from lab05.analysis import analyze_dataset, clean_records
from lab05.parsing import PageStructureError, parse_page


def test_parse_page_ignores_outside_elements():
    html = """
    <html>
      <body>
        <article class="measurement" data-id="OUTSIDE">
          <time datetime="2026-10-19">Date</time>
          <span class="group">group-1</span>
          <span class="x">10</span>
          <span class="y">20</span>
        </article>
        <main id="measurements">
          <p>999999 Це не запис.</p>
          <article class="measurement" data-id="V07-001">
            <h2>Спостереження <span>1</span></h2>
            <time datetime="2026-10-19">Дата: 2026-10-19</time>
            <span class="group"> group-1 </span>
            <span class="x"> 0 </span>
            <span class="y"> 1,20 </span>
          </article>
        </main>
      </body>
    </html>
    """
    records = parse_page(html, "page_1.html")
    assert len(records) == 1
    assert records[0]["record_id"] == "V07-001"
    assert records[0]["x"] == "0"
    assert records[0]["y"] == "1,20"


def test_parse_page_missing_container_raises():
    with pytest.raises(PageStructureError):
        parse_page("<html><body><p>Empty</p></body></html>", "page_1.html")


def test_cleaning_comma_missing_y_and_invalid_text():
    raw = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "R1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "12,5",
                "y": "3,75",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "R2",
                "observed_at": "2026-10-19",
                "group": "group-2",
                "x": "20",
                "y": "—",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "R3",
                "observed_at": "2026-10-19",
                "group": "group-3",
                "x": "30",
                "y": "помилка",
            },
        ]
    )
    clean_df, rejected_df, metrics = clean_records(raw)
    assert metrics["raw_count"] == 3
    assert metrics["rejected_count"] == 1
    assert metrics["clean_count"] == 2
    assert metrics["missing_y_count"] == 1

    assert clean_df.loc[0, "x"] == pytest.approx(12.5)
    assert clean_df.loc[0, "y"] == pytest.approx(3.75)
    assert pd.isna(clean_df.loc[1, "y"])
    assert rejected_df.loc[0, "record_id"] == "R3"


def test_duplicate_id_keeps_first_valid():
    raw = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "DUP-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "10",
                "y": "5,0",
            },
            {
                "source_file": "page_2.html",
                "card_index": 2,
                "record_id": "DUP-1",
                "observed_at": "2026-10-20",
                "group": "group-2",
                "x": "99",
                "y": "99,0",
            },
        ]
    )
    clean_df, rejected_df, metrics = clean_records(raw)
    assert rejected_df.empty
    assert metrics["duplicate_count"] == 1
    assert metrics["clean_count"] == 1
    assert clean_df.loc[0, "source_file"] == "page_1.html"
    assert clean_df.loc[0, "x"] == pytest.approx(10.0)


def test_reference_example_section_6_2():
    raw = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "ID-1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "1",
                "y": "10",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "ID-2",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "2",
                "y": "",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "ID-3",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "3",
                "y": "30",
            },
        ]
    )
    clean_df, _, metrics = clean_records(raw)
    group_df, summary = analyze_dataset(
        clean_df=clean_df,
        quality_metrics=metrics,
        variant=7,
        threshold=30,
    )
    assert group_df.loc[0, "rows"] == 3
    assert group_df.loc[0, "known_y"] == 2
    assert group_df.loc[0, "missing_y"] == 1
    assert group_df.loc[0, "mean_y"] == pytest.approx(20.0)
    assert group_df.loc[0, "median_y"] == pytest.approx(20.0)
    assert group_df.loc[0, "above_count"] == 1

    assert summary["numpy_summary"]["mean_y"] == pytest.approx(20.0)
    assert summary["numpy_summary"]["std_y"] == pytest.approx(10.0)
    assert summary["correlation"]["overall"] == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }
    assert summary["correlation"]["by_group"]["group-1"] == {
        "pairs": 2,
        "r": None,
        "status": "insufficient_data",
    }


def test_negative_perfect_correlation():
    clean_df = pd.DataFrame(
        {
            "source_file": ["page_1.html"] * 3,
            "card_index": [1, 2, 3],
            "record_id": ["A", "B", "C"],
            "observed_at": ["2026-10-19"] * 3,
            "group": ["group-1"] * 3,
            "x": [1.0, 2.0, 3.0],
            "y": [3.0, 2.0, 1.0],
        }
    )
    metrics = {
        "raw_count": 3,
        "rejected_count": 0,
        "duplicate_count": 0,
        "clean_count": 3,
        "missing_y_count": 0,
    }
    _, summary = analyze_dataset(
        clean_df=clean_df, quality_metrics=metrics, variant=7, threshold=2
    )
    assert summary["correlation"]["overall"]["status"] == "ok"
    assert summary["correlation"]["overall"]["r"] == pytest.approx(-1.0)
