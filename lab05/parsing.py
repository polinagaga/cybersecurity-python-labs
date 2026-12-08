from bs4 import BeautifulSoup


class PageStructureError(ValueError):
    """Помилка очікуваної структури HTML-сторінки."""


def parse_page(html: str, source_file: str) -> list[dict[str, str | int]]:
    """Розбирає HTML-сторінку та повертає первинні записи карток."""
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one("main#measurements")
    if container is None:
        raise PageStructureError(
            f"У файлі '{source_file}' відсутній контейнер 'main#measurements'."
        )

    cards = container.select("article.measurement")
    if not cards:
        raise PageStructureError(
            f"У файлі '{source_file}' не знайдено карток 'article.measurement'."
        )

    records: list[dict[str, str | int]] = []
    for index, card in enumerate(cards, start=1):
        time_el = card.select_one("time")
        group_el = card.select_one(".group")
        x_el = card.select_one(".x")
        y_el = card.select_one(".y")

        record_id = (card.get("data-id") or "").strip()
        observed_at = (time_el.get("datetime") or "").strip() if time_el else ""
        group = group_el.get_text(" ", strip=True) if group_el else ""
        x_val = x_el.get_text(" ", strip=True) if x_el else ""
        y_val = y_el.get_text(" ", strip=True) if y_el else ""

        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": record_id,
                "observed_at": observed_at,
                "group": group,
                "x": x_val,
                "y": y_val,
            }
        )

    return records
