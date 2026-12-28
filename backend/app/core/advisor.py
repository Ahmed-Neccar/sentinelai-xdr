"""Closed Turkish and English grammar. No user-supplied expressions."""

import re
from datetime import timedelta

from app.core.ai_reports import turkish_lower, validate_events


def verify_search(items, criteria):
    validate_events(items)
    if len(items) > criteria["size"]:
        raise LookupError
    previous = None
    for item in items:
        stamp = item["event_time"]
        key = (stamp, str(item["id"]))
        if (
            not criteria["start"] <= stamp < criteria["end"]
            or (previous is not None and key >= previous)
            or ("severity" in criteria and item["severity"] != criteria["severity"])
        ):
            raise LookupError
        previous = key


LEVEL = {"kritik": "critical", "yüksek": "high", "orta": "medium", "düşük": "low"}
EN_QUESTION = re.compile(
    r"(?:show|list) (?:(critical|high|medium|low) )?events (?:in|from) the last "
    r"([1-9][0-9]?) hours?(?: limit ([1-9][0-9]?))?\??"
)
QUESTION = re.compile(
    r"son ([1-9][0-9]?) saat(?:teki| içinde| içindeki)? "
    r"(?:(kritik|yüksek|orta|düşük) )?olayları (?:göster|listele)"
    r"(?: ilk ([1-9][0-9]?))?\??"
)


def plan(question, organization, now):
    if len(question) > 160 or not organization:
        raise ValueError("Unsupported question")
    query = question.strip().replace("İ", "i").lower()
    turkish = turkish_lower(question.strip())
    if match := QUESTION.fullmatch(query) or QUESTION.fullmatch(turkish):
        hours, level, size = match.groups()
        level = LEVEL.get(level)
    elif match := EN_QUESTION.fullmatch(query):
        level, hours, size = match.groups()
    else:
        raise ValueError("Unsupported question")
    hours, size = int(hours), int(size or 20)
    if hours > 24 or size > 50 or hours * size > 480:
        raise ValueError("Query budget exceeded")
    params = dict(org=organization, start=now - timedelta(hours=hours), end=now, size=size)
    sql = (
        "SELECT id,event_time,event_type,host_id,severity FROM security_events "
        "WHERE organization_id=:org AND event_time>=:start AND event_time<:end"
    )
    if level:
        sql += " AND severity=:severity"
        params["severity"] = level
    return sql + " ORDER BY event_time DESC,id DESC LIMIT :size", params


def valid_basis(status, severity):
    return status in {
        "new",
        "investigating",
        "resolved",
        "false-positive",
        "open",
        "closed",
        "in_progress",
    } and severity in {"critical", "high", "medium", "low", "informational", "info"}


def advise(status, severity, decision, record, language="tr"):
    if not valid_basis(status, severity):
        raise ValueError("Case evidence unavailable")
    urgent = severity in ("critical", "high")
    proposal = (
        "Kanıtları koruyun ve izolasyon gereğini olay yöneticisiyle değerlendirin."
        if urgent
        else "İlgili olayları doğrulayın ve vaka sahibine iletin."
    )
    result = {
        "summary": f"Vaka durumu {status}, önem seviyesi {severity}. Etki doğrulanmadı.",
        "recommendation": proposal,
        "basis": {"severity": severity, "status": status, "policy": "v1"},
        "decision": decision if decision in ("review", "accept", "reject") else "blocked",
        "execution": "disabled",
    }
    if language == "en":
        result["summary"] = f"Case status {status}, severity {severity}. Impact is unconfirmed."
        result["recommendation"] = (
            "Preserve evidence and discuss the need for isolation with the incident lead."
            if urgent
            else "Verify related events and notify the case owner."
        )
    if status in ("resolved", "false-positive", "closed"):
        result["recommendation"] = (
            "Review the closure reason and check for new evidence."
            if language == "en"
            else "Kapanış gerekçesini inceleyin ve yeni kanıt olup olmadığını kontrol edin."
        )
    record(result)
    return result
