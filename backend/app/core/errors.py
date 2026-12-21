from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.contract import error_body, version_headers


class AppError(HTTPException):
    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: dict | None = None,
    ) -> None:
        super().__init__(status_code=status_code, detail=message)
        self.code = code
        self.message = message
        self.details = details or {}


async def http_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, StarletteHTTPException):
        return JSONResponse(
            status_code=500,
            content=error_body("internal_error", "An unexpected error occurred"),
        )
    code = getattr(exc, "code", None) or f"http_{exc.status_code}"
    message = exc.detail if isinstance(exc.detail, str) else "Request failed"
    details = getattr(exc, "details", {}) or {}
    return JSONResponse(
        status_code=exc.status_code,
        headers=exc.headers,
        content=error_body(code, message, details),
    )


async def validation_exception_handler(request: Request, exc: ValidationError) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        content=error_body("validation_error", "Request validation failed"),
    )


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse(
        status_code=500,
        headers=version_headers(request.url.path),
        content=error_body("internal_error", "An unexpected error occurred"),
    )
