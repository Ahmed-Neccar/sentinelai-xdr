from app.ingestion.parsers import ADAPTERS, load_records, normalize_generic

__all__ = ["ADAPTERS", "load_records", "normalize_generic", "process_ingestion_job"]


def __getattr__(name):
    # Offline parsers do not need the database service.
    if name == "process_ingestion_job":
        from app.ingestion.service import process_ingestion_job

        return process_ingestion_job
    raise AttributeError(name)
