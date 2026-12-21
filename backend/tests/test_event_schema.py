import pytest
from app.ingestion.parsers import ADAPTERS, MAX_FIELD, RowError, validate_normalized_event


def test_all_ingestion_adapters_produce_valid_schema_v1_events() -> None:
    samples = {
        "generic_json": {"event_time": "2026-10-23T10:00:00Z", "event_type": "net.conn"},
        "generic_csv": {"event_time": "2026-10-23T10:00:00Z", "event_type": "net.conn"},
        "zeek_json": {
            "ts": "2026-10-23T10:00:00Z",
            "uid": "C-test",
            "id": {"orig_h": "192.0.2.10", "resp_h": "192.0.2.20", "orig_p": 50000, "resp_p": 443},
            "proto": "tcp",
        },
        "suricata_eve": {
            "timestamp": "2026-10-23T10:00:00Z",
            "event_type": "alert",
            "src_ip": "192.0.2.10",
            "dest_ip": "192.0.2.20",
            "src_port": 50000,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {"severity": 1, "signature": "Example alert"},
        },
        "aws_cloudtrail": {
            "eventTime": "2026-10-23T10:00:00Z",
            "eventName": "ConsoleLogin",
            "eventSource": "signin.amazonaws.com",
        },
        "azure_activity": {
            "eventTimestamp": "2026-10-23T10:00:00Z",
            "operationName": "Microsoft.Authorization/roleAssignments/write",
        },
        "entra_signin": {
            "createdDateTime": "2026-10-23T10:00:00Z",
            "status": {"errorCode": 0},
        },
    }

    for adapter, raw in samples.items():
        normalized = ADAPTERS[adapter](raw, 1)
        validated = validate_normalized_event(normalized, 1)
        assert validated["schema_version"] == 1
        assert validated["event_time"].utcoffset().total_seconds() == 0


@pytest.mark.parametrize("field", ["src_port", "dst_port"])
@pytest.mark.parametrize(
    ("value", "expected"),
    [("0", 0), ("65535", 65535), ("-1", None), ("65536", None), ("", None), ("abc", None)],
)
def test_generic_csv_port_bounds(field: str, value: str, expected: int | None) -> None:
    raw = {"event_time": "2026-10-23T10:00:00Z", "event_type": "net.conn", field: value}
    normalized = ADAPTERS["generic_csv"](raw, 1)
    assert type(normalized[field]) is type(expected)
    assert normalized[field] == expected

    event = validate_normalized_event(normalized, 1)
    assert event[field] == expected


def test_schema_validation_quarantines_bad_fields_without_echoing_values() -> None:
    normalized = ADAPTERS["generic_json"](
        {"event_time": "2026-10-23T10:00:00Z", "event_type": "net.conn"}, 1
    )
    normalized.update({"src_ip": "not-an-ip", "dst_port": 70000, "schema_version": 2})

    with pytest.raises(RowError) as error:
        validate_normalized_event(normalized, 7)

    assert error.value.row_number == 7
    assert "src_ip" in error.value.message
    assert "dst_port" in error.value.message
    assert "schema_version" in error.value.message
    assert "not-an-ip" not in error.value.message


@pytest.mark.parametrize(
    ("byte_fields", "expected"),
    [
        ({"orig_bytes": 120, "resp_bytes": 350}, 470),
        ({"orig_bytes": 120}, 120),
        ({"resp_bytes": 350}, 350),
        ({}, 0),
    ],
)
def test_zeek_connection_total_bytes(byte_fields: dict[str, int], expected: int) -> None:
    raw = {
        "ts": "2026-10-23T10:00:00Z",
        "uid": "C-byte-count",
        "id": {"orig_h": "192.0.2.10", "resp_h": "192.0.2.20"},
        **byte_fields,
    }
    event = validate_normalized_event(ADAPTERS["zeek_json"](raw, 1), 1)

    assert event["attributes"]["bytes"] == expected


@pytest.mark.parametrize(
    "fields",
    [
        {"proto": "tcp", "service": "ssl", "conn_state": "SF"},
        {"proto": "udp", "conn_state": "S0"},
        {},
    ],
)
def test_zeek_connection_attributes(fields: dict[str, str]) -> None:
    raw = {
        "ts": "2026-10-23T10:00:00Z",
        "uid": "C-attributes",
        "id": {"orig_h": "192.0.2.10", "resp_h": "192.0.2.20"},
        **fields,
    }
    event = validate_normalized_event(ADAPTERS["zeek_json"](raw, 1), 1)
    attributes = event["attributes"]

    assert attributes["protocol"] == fields.get("proto")
    assert attributes["service"] == fields.get("service")
    assert attributes["conn_state"] == fields.get("conn_state")


@pytest.mark.parametrize(
    "fields, row_number",
    [({}, 13), ({"ts": None}, 27)],
    ids=["missing", "null"],
)
def test_zeek_connection_requires_ts(fields: dict[str, object], row_number: int) -> None:
    raw = {"uid": "C-test", "id.orig_h": "192.0.2.10", "id.resp_h": "192.0.2.20", **fields}

    with pytest.raises(RowError) as error:
        ADAPTERS["zeek_json"](raw, row_number)

    assert error.value.row_number == row_number
    assert error.value.message == "Zeek conn record missing ts"


@pytest.mark.parametrize(
    ("nested", "expected"),
    [
        pytest.param(
            {"orig_h": "192.0.2.10", "orig_p": 51000, "resp_h": "192.0.2.20", "resp_p": 443},
            ("192.0.2.10", 51000, "192.0.2.20", 443),
            id="nested-wins-all-conflicts",
        ),
        pytest.param(
            {"orig_h": "192.0.2.10", "resp_p": 443},
            ("192.0.2.10", 52000, "198.51.100.20", 443),
            id="fallback-source-port-and-destination-ip",
        ),
        pytest.param(
            {"orig_p": 51000, "resp_h": "192.0.2.20"},
            ("198.51.100.10", 51000, "192.0.2.20", 8443),
            id="fallback-source-ip-and-destination-port",
        ),
    ],
)
def test_zeek_connection_id_field_precedence(
    nested: dict[str, object], expected: tuple[str, int, str, int]
) -> None:
    raw = {
        "ts": "2026-10-23T10:00:00Z",
        "id": nested,
        "id.orig_h": "198.51.100.10",
        "id.orig_p": 52000,
        "id.resp_h": "198.51.100.20",
        "id.resp_p": 8443,
    }
    event = validate_normalized_event(ADAPTERS["zeek_json"](raw, 1), 1)

    assert (event["src_ip"], event["src_port"], event["dst_ip"], event["dst_port"]) == expected


@pytest.mark.parametrize(
    ("orig_p", "resp_p", "expected"),
    [
        (0, 65535, (0, 65535)),
        (65535, 0, (65535, 0)),
        (-1, 443, (None, 443)),
        (65536, 443, (None, 443)),
        (51000, -1, (51000, None)),
        (51000, 65536, (51000, None)),
    ],
)
def test_zeek_connection_port_boundaries(
    orig_p: int, resp_p: int, expected: tuple[int | None, int | None]
) -> None:
    raw = {
        "ts": "2026-10-23T10:00:00Z",
        "id": {"orig_h": "192.0.2.10", "resp_h": "192.0.2.20", "orig_p": orig_p, "resp_p": resp_p},
    }
    event = ADAPTERS["zeek_json"](raw, 1)

    assert (event["src_port"], event["dst_port"]) == expected


@pytest.mark.parametrize("suffix", ["", "X"], ids=["at-limit", "over-limit"])
def test_zeek_connection_uid_length_limit(suffix: str) -> None:
    expected = "C" * (MAX_FIELD - 1) + "Z"
    raw = {
        "ts": "2026-10-23T10:00:00Z",
        "uid": expected + suffix,
        "id": {"orig_h": "192.0.2.10", "resp_h": "192.0.2.20"},
    }
    event = ADAPTERS["zeek_json"](raw, 1)

    assert event["attributes"]["connection_id"] == event["dedup_key"] == expected
    assert event["host_id"] is None


def test_zeek_connection_uid_is_not_misclassified_as_endpoint_host() -> None:
    event = ADAPTERS["zeek_json"](
        {
            "ts": "2026-10-23T10:00:00Z",
            "uid": "C-unique-connection",
            "id": {"orig_h": "192.0.2.10", "resp_h": "192.0.2.20"},
        },
        1,
    )

    assert event["host_id"] is None
    assert event["attributes"]["connection_id"] == "C-unique-connection"
    assert event["dedup_key"] == "C-unique-connection"


def test_zeek_ignores_untrusted_host_id_and_preserves_connection_uid() -> None:
    event = ADAPTERS["zeek_json"](
        {
            "ts": "2026-10-23T10:00:00Z",
            "uid": "C-unique-connection",
            "host_id": "endpoint-42",
            "id": {"orig_h": "192.0.2.10", "resp_h": "192.0.2.20"},
        },
        1,
    )

    assert event["host_id"] is None
    assert event["attributes"]["connection_id"] == "C-unique-connection"
    assert event["dedup_key"] == "C-unique-connection"


@pytest.mark.parametrize(
    ("severity", "expected"),
    [(1, "high"), (2, "medium"), (3, "low"), (None, "informational"), (99, "informational")],
    ids=["high", "medium", "low", "missing", "unknown"],
)
def test_suricata_alert_severity_and_metadata(severity: int | None, expected: str) -> None:
    alert = {"signature": "Synthetic alert", "signature_id": 1000001}
    if severity is not None:
        alert["severity"] = severity
    raw = {"timestamp": "2026-10-23T10:00:00Z", "event_type": "alert", "alert": alert}

    event = validate_normalized_event(ADAPTERS["suricata_eve"](raw, 1), 1)

    assert event["severity"] == expected
    assert event["event_type"] == "suricata.alert"
    assert event["attributes"]["message"] == "Synthetic alert"
    assert event["attributes"]["sid"] == 1000001


@pytest.mark.parametrize("suffix", ["", "x"], ids=["at-limit", "one-over-limit"])
def test_suricata_alert_signature_limit(suffix: str) -> None:
    expected = "a" * (MAX_FIELD - 1) + "b"
    raw = {
        "timestamp": "2026-10-23T10:00:00Z",
        "event_type": "alert",
        "alert": {"signature": expected + suffix, "signature_id": 1000042},
    }

    attributes = ADAPTERS["suricata_eve"](raw, 1)["attributes"]

    assert attributes["message"] == expected
    assert attributes["sid"] == 1000042


@pytest.mark.parametrize(
    "context",
    [
        pytest.param({}, id="neither"),
        pytest.param({"host": "sensor-east"}, id="host-only"),
        pytest.param({"flow_id": 12345}, id="flow-only"),
        pytest.param({"host": "sensor-east", "flow_id": 12345}, id="both"),
    ],
)
def test_suricata_alert_dedup_key_is_none(context: dict[str, object]) -> None:
    raw = {
        "timestamp": "2026-10-23T10:00:00Z",
        "event_type": "alert",
        "alert": {"signature": "Synthetic alert", "signature_id": 1000001},
        **context,
    }

    event = ADAPTERS["suricata_eve"](raw, 1)

    assert event["dedup_key"] is None


@pytest.mark.parametrize(
    "fields, row_number",
    [({}, 17), ({"timestamp": None}, 29)],
    ids=["missing", "null"],
)
def test_suricata_rejects_missing_timestamp(fields: dict[str, object], row_number: int) -> None:
    raw = {"event_type": "flow", **fields}

    with pytest.raises(RowError) as error:
        ADAPTERS["suricata_eve"](raw, row_number)

    assert error.value.row_number == row_number
    assert "missing timestamp" in error.value.message


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        pytest.param({}, "suricata.unknown", id="missing"),
        pytest.param({"event_type": "dns"}, "suricata.dns", id="normal"),
        pytest.param(
            {"event_type": "a" * 118 + "bc"},
            "suricata." + "a" * 118 + "b",
            id="truncated-at-128-including-prefix",
        ),
    ],
)
def test_suricata_event_type(fields: dict[str, str], expected: str) -> None:
    raw = {"timestamp": "2026-10-23T10:00:00Z", **fields}
    event = ADAPTERS["suricata_eve"](raw, 1)

    assert event["event_type"] == expected


@pytest.mark.parametrize(
    ("field", "output"), [("src_port", "src_port"), ("dest_port", "dst_port")]
)
@pytest.mark.parametrize(
    ("value", "expected"),
    [(0, 0), (65535, 65535), (-1, None), (65536, None), ("", None), ("abc", None)],
)
def test_suricata_eve_port_bounds(
    field: str, output: str, value: int | str, expected: int | None
) -> None:
    raw = {"timestamp": "2026-10-23T10:00:00Z", "event_type": "flow", field: value}
    event = validate_normalized_event(ADAPTERS["suricata_eve"](raw, 1), 1)

    assert type(event[output]) is type(expected)
    assert event[output] == expected


def test_suricata_flow_without_alert_preserves_endpoints_and_protocol() -> None:
    raw = {
        "timestamp": "2026-10-23T10:00:00Z",
        "event_type": "flow",
        "src_ip": "192.0.2.10",
        "src_port": 53001,
        "dest_ip": "198.51.100.20",
        "dest_port": 53,
        "proto": "UDP",
    }

    event = validate_normalized_event(ADAPTERS["suricata_eve"](raw, 1), 1)

    assert event["event_type"] == "suricata.flow"
    assert event["severity"] == "informational"
    assert event["attributes"]["message"] is None
    assert event["attributes"]["sid"] is None
    assert event["src_ip"] == "192.0.2.10"
    assert event["src_port"] == 53001
    assert event["dst_ip"] == "198.51.100.20"
    assert event["dst_port"] == 53
    assert event["attributes"]["protocol"] == "UDP"


def test_suricata_source_host_context_is_not_endpoint_identity() -> None:
    event = ADAPTERS["suricata_eve"](
        {
            "timestamp": "2026-10-23T10:00:00Z",
            "event_type": "alert",
            "host": "sensor-east",
            "src_ip": "192.0.2.10",
            "dest_ip": "192.0.2.20",
        },
        1,
    )

    assert event["host_id"] is None
    assert event["attributes"]["source_host_context"] == "sensor-east"


@pytest.mark.parametrize("suffix", ["", "x"], ids=["at-limit", "one-over-limit"])
def test_suricata_source_host_context_limit(suffix: str) -> None:
    expected = "a" * (MAX_FIELD - 1) + "b"
    raw = {
        "timestamp": "2026-10-23T10:00:00Z",
        "event_type": "alert",
        "host": expected + suffix,
    }

    event = ADAPTERS["suricata_eve"](raw, 1)

    assert event["attributes"]["source_host_context"] == expected
    assert event["host_id"] is None


def test_generic_json_masks_nested_secrets_without_losing_context() -> None:
    raw = {
        "event_time": "2026-01-15T12:01:40Z",
        "event_type": "auth.success",
        "username": "lab-control",
        "context": [{"api_key": "synthetic-marker", "result": "ok"}],
    }
    event = validate_normalized_event(ADAPTERS["generic_json"](raw, 1), 1)
    assert event["attributes"]["username"] == "lab-control"
    assert event["raw_payload"]["context"] == [{"api_key": "[redacted]", "result": "ok"}]
    assert "synthetic-marker" not in str(event)
