API_PREFIX = "/api/v1"


def version_headers(path: str) -> dict[str, str]:
    if path == API_PREFIX or path.startswith(API_PREFIX + "/"):
        return {"API-Version": "1"}
    return {}


def error_body(code: str, message: str, details: dict | None = None) -> dict:
    return {"error": {"code": code, "message": message, "details": details or {}}}
