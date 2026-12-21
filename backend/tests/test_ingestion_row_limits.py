import json

import pytest

from app.ingestion.parsers import load_records


@pytest.mark.parametrize("layout", ["array", "events", "csv"])
@pytest.mark.parametrize("count", [2, 3], ids=["at_limit", "one_over"])
def test_load_records_row_limit(layout, count):
    rows = [{"id": str(i), "name": f"event-{i}"} for i in range(count)]
    if layout == "csv":
        # The header is additional to the two allowed data rows.
        content = "id,name\n" + "".join(
            f"{row['id']},{row['name']}\n" for row in rows
        )
        filename, adapter = "events.csv", "generic_csv"
    else:
        content = json.dumps({"events": rows} if layout == "events" else rows)
        filename, adapter = "events.json", "generic_json"

    if count == 2:
        assert load_records(content.encode(), filename, adapter, max_rows=2) == rows
    else:
        with pytest.raises(ValueError, match="Row count exceeds limit of 2"):
            load_records(content.encode(), filename, adapter, max_rows=2)
