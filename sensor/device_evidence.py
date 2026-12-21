"""Completeness checks for externally verified device reports, never signature verification."""
import re


def missing_evidence(records):
    missing = {"Windows", "Linux", "macOS"}
    for row in records:
        if (isinstance(row, dict) and row.get("platform") in tuple(missing)
                and row.get("physical_device") is True
                and row.get("simulated") is False
                and row.get("install_signature_verified") is True
                and row.get("update_signature_verified") is True
                and all(isinstance(row.get(k), str) and row[k].strip() == row[k] and row[k]
                        for k in ("device_ref", "signer", "before", "after"))
                and row["before"] != row["after"]
                and all(row.get(key) is True for key in
                        ("install_verified", "update_verified", "healthy_after_update"))
                and all(isinstance(row.get(key), str) and re.fullmatch("[0-9a-f]{64}", row[key]) for key in
                        ("install_sha256", "update_sha256"))
                and row["install_sha256"] != row["update_sha256"]):
            missing.discard(row.get("platform"))
    return missing
