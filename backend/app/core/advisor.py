"""Closed Turkish grammar. No user-supplied identifiers or expressions."""

import re
from datetime import timedelta

LEVEL = {"kritik": "critical", "yüksek": "high", "orta": "medium", "düşük": "low"}
QUESTION = re.compile(
    r"son ([1-9][0-9]?) saat(?:teki| içinde| içindeki)? "
    r"(?:(kritik|yüksek|orta|düşük) )?olayları (?:göster|listele)"
    r"(?: ilk ([1-9][0-9]?))?\??"
)


def plan(question, organization, now):
    match = (
        QUESTION.fullmatch(question.strip().replace("İ", "i").lower())
        if len(question) <= 160
        else None
    )
    if not match or not organization:
        raise ValueError("Unsupported question")
    hours, level, size = match.groups()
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
        params["severity"] = LEVEL[level]
    return sql + " ORDER BY event_time DESC,id DESC LIMIT :size", params


def advise(status, severity, decision, record):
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
    record(result)
    return result
