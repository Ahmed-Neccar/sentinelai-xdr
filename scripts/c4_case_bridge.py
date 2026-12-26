"""JSON lines transport for c4_case_browser.cjs. Use only on disposable test DBs."""
import json
import os
import sys
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

if not os.getenv("MFA_TEST_DATABASE_URL") or (
    os.environ["MFA_TEST_DATABASE_URL"] != os.getenv("DATABASE_URL")
):
    raise SystemExit("A dedicated test database is required")

sys.path.insert(0, str(Path.cwd() / "tests"))
sys.path.insert(0, str(Path.cwd()))
from conftest import _tenant_context  # noqa: E402


def reply(**values):
    print(json.dumps(values), flush=True)


def run():
    tenant_context = contextmanager(_tenant_context)
    with tenant_context("qa-browser") as tenant:
        headers = tenant.headers["analyst"]
        client = tenant.client
        base = "/api/v1/cases"
        created = client.post(base, headers=headers, json={"title": "Offline QA"})
        assert created.status_code == 201
        target = base + "/" + created.json()["id"]
        reply(ready=True)
        for line in sys.stdin:
            request = json.loads(line)
            if request.get("stop"):
                break
            url = urlsplit(request["url"])
            if request["method"] == "GET" and url.path == base:
                result = client.get(base + "?" + url.query, headers=headers)
            elif request["method"] == "PATCH" and url.path == target:
                body = request["body"]
                assert set(body) == {"status"}
                result = client.patch(target, json=body, headers=headers)
            else:
                reply(status=404, json={})
                continue
            reply(status=result.status_code, json=result.json())


if __name__ == "__main__":
    run()
