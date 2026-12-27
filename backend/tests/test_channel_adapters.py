import json

import httpx
import pytest
from app.notifications.delivery import DeliveryError, build_message, send, validate_target

MAIL = {"to": "user@example.org", "from": "ops@example.org", "api_key": "x" * 32}
TEAMS = {"url": "https://teams.example.org/private"}
MESSAGE = build_message(event_type="test", title="Örnek", severity="high")


@pytest.mark.parametrize("kind,target", [("email", MAIL), ("teams", TEAMS)])
@pytest.mark.parametrize("status", [202, 302, 503])
def test_isolated_transport(kind, target, status):
    def handle(request):
        assert request.method == "POST"
        data = json.loads(request.content)
        assert MAIL["api_key"] not in str(data)
        if kind == "email":
            assert request.headers["host"] == "api.sendgrid.com"
            assert request.headers["authorization"] == "Bearer " + MAIL["api_key"]
            assert data["personalizations"][0]["to"][0]["email"] == MAIL["to"]
            assert "Örnek" in data["content"][0]["value"]
        else:
            assert "authorization" not in request.headers
            card = data["attachments"][0]["content"]
            assert "Örnek" in card["body"][0]["text"]
        return httpx.Response(status, text="private")

    def attempt():
        send(
            kind,
            validate_target(kind, target),
            MESSAGE,
            resolver=lambda *_: ["192.0.2.1"],
            transport=httpx.MockTransport(handle),
        )

    if status == 202:
        attempt()
    else:
        with pytest.raises(DeliveryError, match=f"^Destination answered HTTP {status}$"):
            attempt()


@pytest.mark.parametrize("bad", [{"to": "a@b.org,c@d.org"}, {"api_key": "bad"}, TEAMS])
def test_email_rejects_override(bad):
    with pytest.raises(ValueError):
        validate_target("email", {**MAIL, **bad})
