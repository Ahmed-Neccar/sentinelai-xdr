"""Read-only detection reports over explicitly linked evidence."""

from collections import Counter
from datetime import datetime
from unicodedata import category
from uuid import UUID

PROMPTS = (
    ("alarmı açıkla", "explain alert"),
    ("zaman çizelgesini göster", "show timeline"),
    ("cihaz ilişkilerini göster", "show device relationships"),
    ("olası kök nedeni açıkla", "explain possible root cause"),
    ("riski değerlendir", "assess risk"),
    ("yönetici raporu hazırla", "prepare executive report"),
)

SQL = """
SELECT d.id AS alert_id,d.detector_kind,d.rule_id,d.severity AS level,d.status,
       e.id,e.event_time,e.event_type,e.host_id,e.severity
FROM detections d
JOIN detection_evidence l ON l.detection_id=d.id AND l.organization_id=:org
JOIN security_events e ON e.id=l.event_id AND e.organization_id=:org
WHERE d.organization_id=:org AND d.id=:alert
ORDER BY e.event_time,e.id LIMIT 51
"""


def turkish_lower(value: str) -> str:
    return value.replace("I", "ı").replace("İ", "i").lower()


def valid_event_id(value):
    try:
        return str(UUID(str(value))) == str(value)
    except ValueError:
        return False


def validate_events(rows):
    seen = set()
    for row in rows:
        event_id = str(row["id"])
        if not valid_event_id(event_id) or event_id in seen:
            raise LookupError
        seen.add(event_id)
        if not isinstance(row["event_time"], datetime) or row["severity"] not in (
            "critical",
            "high",
            "medium",
            "low",
            "info",
            "informational",
        ):
            raise LookupError
        for value in (row["event_type"], "" if row["host_id"] is None else row["host_id"]):
            if not isinstance(value, str) or any(
                category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for c in value
            ):
                raise LookupError
        if (
            not row["event_type"].strip()
            or row["event_time"].utcoffset() is None
            or (row["host_id"] and not row["host_id"].strip())
        ):
            raise LookupError


def _login_sequence(items):
    """Cite the first observed sequence. A shared device does not identify an account."""
    failures: dict[str, list[int]] = {}
    for position, row in enumerate(items, 1):
        host = row["host_id"]
        if not host:
            continue
        if row["event_type"] == "auth.failure":
            prior = failures.setdefault(host, [])
            if not prior or items[prior[-1] - 1]["event_time"] < row["event_time"]:
                prior.append(position)
        elif row["event_type"] == "auth.success":
            prior = failures.pop(host, [])
            if len(prior) >= 2 and items[prior[-1] - 1]["event_time"] < row["event_time"]:
                return f"[{prior[-2]}, {prior[-1]}, {position}]"
    return None


def report(question, org, fetch):
    prompt, _, key = question.strip().replace("İ", "i").lower().removesuffix("?").rpartition(" ")
    turkish = turkish_lower(question.strip())
    tr_prompt = turkish.removesuffix("?").rpartition(" ")[0]
    for position, pair in enumerate(PROMPTS):
        if prompt in pair or tr_prompt == pair[0]:
            prompt = pair[1] if prompt == pair[1] else pair[0]
            index = position
            break
    else:
        return None
    if not org or len(question) > 160 or not valid_event_id(key):
        raise ValueError("Invalid alert")
    rows = fetch(SQL, {"org": org, "alert": UUID(key)})
    if not rows:
        raise LookupError
    validate_events(rows)
    if any(str(row["alert_id"]) != key for row in rows):
        raise LookupError
    for previous, current in zip(rows, rows[1:], strict=False):
        if (
            current["level"] != previous["level"]
            or current["detector_kind"] != previous["detector_kind"]
            or (current["event_time"], str(current["id"]))
            <= (previous["event_time"], str(previous["id"]))
        ):
            raise LookupError
    items = [
        {k: row[k] for k in ("id", "event_time", "event_type", "host_id", "severity")}
        for row in rows[:50]
    ]
    tr = prompt == pair[0]

    def phrase(turkish, english):
        return turkish if tr else english

    first = rows[0]
    hosts = Counter(r["host_id"] for r in items if r["host_id"] and str(r["host_id"]).strip())
    if index == 2 and not hosts:
        raise LookupError
    patterns = Counter(r["event_type"] for r in items).most_common(2)
    kind, count = patterns[0]
    tied = len(patterns) == 2 and count == patterns[1][1]
    level = first["level"]
    elevated = [
        str(i) for i, row in enumerate(items, 1) if row["severity"] in ("high", "critical")
    ]
    urgent = level in ("high", "critical") or bool(elevated)
    priority = (
        phrase("Acil inceleme", "Urgent review")
        if urgent
        else phrase("Standart inceleme", "Routine review")
    )
    if level not in {"critical", "high", "medium", "low", "info", "informational"}:
        raise LookupError

    def citations(field, value):
        return (
            "[" + ", ".join(str(i) for i, row in enumerate(items, 1) if row[field] == value) + "]"
        )

    devices = ", ".join(
        f"#{i} ({n}) {citations('host_id', host)}" for i, (host, n) in enumerate(hosts.items(), 1)
    )
    detector = {
        "rule": phrase("Kural eşleşmesi", "Rule match"),
        "anomaly": phrase("Anomali tespiti", "Anomaly detection"),
        "supervised": phrase("Model tespiti", "Model detection"),
    }.get(first["detector_kind"], phrase("Tespit", "Detection"))
    category = {
        "login": phrase("oturum açma", "login"),
        "auth.failure": phrase("başarısız kimlik doğrulama", "failed authentication"),
        "auth.success": phrase("başarılı kimlik doğrulama", "successful authentication"),
        "process.start": phrase("süreç başlatma", "process start"),
    }.get(kind, phrase("aynı türde olay", "events of the same type"))
    pattern = f"{category} × {count} {citations('event_type', kind)}"
    cause = phrase("Neden belirlenemedi.", "Cause unknown.")
    if count > 1 and not tied:
        hypothesis = phrase(
            "Olası tetikleyici tekrarlanan olaylar", "Possible trigger is repeated activity"
        )
        if kind == "auth.failure":
            hypothesis = phrase(
                "Olası neden hatalı kimlik bilgileri veya yetkisiz erişim denemeleri",
                "Possible causes include incorrect credentials or unauthorized access attempts",
            )
        cause = f"{pattern}. {hypothesis}. " + phrase(
            "Nedensellik doğrulanmadı.", "Causality is unconfirmed."
        )
    references = [str(item["id"]) for item in items]
    timeline = phrase("Kanıtlar eskiden yeniye sıralandı.", "Earliest evidence first.")
    start, end = items[0]["event_time"], items[-1]["event_time"]
    timeline += f" [1] {start.isoformat()} → [{len(items)}] {end.isoformat()}"
    if sequence := _login_sequence(items):
        observation = phrase(
            "İki başarısız girişten sonra aynı cihazda başarılı giriş görüldü",
            "Two failed sign-ins were followed by a successful sign-in on the same device",
        )
        caveat = phrase(
            "Aynı hesap olduğu doğrulanmadı. Hesap ve zaman bilgilerini karşılaştırın.",
            "The same account is not confirmed. Compare account details and timestamps.",
        )
        timeline += f". {observation} {sequence}. {caveat}"
        cause = f"{observation} {sequence}. {caveat} " + phrase(
            "Nedensellik doğrulanmadı.", "Causality is unconfirmed."
        )
    if not urgent and len(rows) > 50:
        priority = phrase(
            "Önceliği belirlemeden önce diğer olayları inceleyin",
            "Review the remaining events before assigning priority",
        )
    risk = phrase(
        f"{len(items)} olayın {len(elevated)} tanesi yüksek veya kritik düzeyde.",
        f"{len(elevated)} of {len(items)} events have high or critical severity.",
    )
    if elevated:
        risk += " [" + ", ".join(elevated) + "]"
    answer = (
        phrase(
            f"{detector}. Önem düzeyi {level}. Öne çıkan kanıt {pattern}.",
            f"{detector}. Severity {level}. Key evidence {pattern}.",
        ),
        timeline,
        phrase(
            "Aynı alarmdaki cihazlar (olay sayısı), doğrudan bağlantı doğrulanmadı. ",
            "Devices sharing this alert (event counts), direct links unconfirmed. ",
        )
        + devices,
        cause,
        phrase(
            f"Alarm önem düzeyi {level}. {risk} {priority}. Etki doğrulanmadı.",
            f"Alert severity {level}. {risk} {priority}. Impact unconfirmed.",
        ),
        phrase(
            f"{len(items)} olay, {len(hosts)} bilinen cihaz. "
            f"risk {level}. {risk} {priority}. Etki doğrulanmadı.",
            f"{len(items)} events, {len(hosts)} known devices. "
            f"risk {level}. {risk} {priority}. Impact unconfirmed.",
        ),
    )[index]
    if "[" not in answer:
        answer += " [" + ", ".join(map(str, range(1, len(items) + 1))) + "]"
    if len(rows) > 50:
        answer = phrase("Yalnız ilk 50 olay. ", "First 50 events only. ") + answer
    return dict(
        answer=answer,
        report_type=prompt,
        alert_id=key,
        execution="disabled",
        items=items,
        source_ids=references,
    )
