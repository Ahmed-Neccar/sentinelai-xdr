from pathlib import Path

import pytest
from source_inventory import inventory, pins


def test_inventory_is_complete_and_repeatable():
    root = Path(__file__).resolve().parents[2]
    report = inventory(root)
    assert report == inventory(root)
    components = report["components"]
    assert {c["group"] for c in components} == {
        "backend",
        "sensor",
        "optional-ml",
        "frontend",
        "frontend-image",
        "backend-image",
    }
    assert len({c["bom-ref"] for c in components}) == len(components)
    assert all(c["name"] and c["version"] for c in components)
    assert any(c["name"] == "react" and c["group"] == "frontend" for c in components)


def test_hash_continuation_and_normalized_name():
    assert pins("# note\nSome_Name==1.2 " + chr(92) + "\n  --hash=sha256:abc") == {
        "some-name": "1.2"
    }


@pytest.mark.parametrize(
    "value", ["", "# only", "example>=1", "foo==1\nFoo==2", "-r other.txt", "foo @ local"]
)
def test_reject_ambiguous_input(value):
    with pytest.raises(ValueError):
        pins(value)
