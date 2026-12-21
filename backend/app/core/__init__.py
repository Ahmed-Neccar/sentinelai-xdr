"""Keep pure policy imports independent of deployment configuration."""

__all__ = ["settings"]


def __getattr__(name):
    if name == "settings":
        from app.core.config import settings

        return settings
    raise AttributeError(name)
