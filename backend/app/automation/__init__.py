"""Tenant-scoped simulation sandbox. No response dispatcher or device identifiers."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import DbDep, require_roles
from app.core.errors import AppError
from app.core.permissions import ADMIN, ANALYST, AUDITOR
from app.schemas.common import TokenUser

from .adapters import ADAPTERS
from .store import HistoryStore, checked_document, invalid_history

router = APIRouter(prefix="/automation", tags=["automation"])
Reader = Annotated[TokenUser, Depends(require_roles(ADMIN, ANALYST, AUDITOR))]
Writer = Annotated[TokenUser, Depends(require_roles(ADMIN, ANALYST))]
Manager = Annotated[TokenUser, Depends(require_roles(ADMIN))]


def get_history_store(db: DbDep) -> HistoryStore:
    return HistoryStore(db)


Store = Annotated[HistoryStore, Depends(get_history_store)]
samples = {
    "demo-1": ("alert", "lab-a", 90),
    "demo-2": ("case", "lab-b", 60),
    "demo-3": ("alert", "lab-a", 30),
}


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Step(Input):
    action: Literal[
        "simulate_host_isolation",
        "simulate_account_disable",
        "simulate_source_ip_block",
        "local_case",
        "notification_draft",
        "simulate_failure",
    ]
    seconds: int = Field(ge=1, le=300)
    unavailable: bool = False


class Plan(Input):
    source: Literal["manual", "ai", "ml"] = "manual"
    book: Literal["containment", "triage"]
    base: int = Field(ge=0)
    trigger: Literal["alert", "case"]
    scope: Literal["lab-a", "lab-b"]
    minimum: int = Field(ge=0, le=100)
    steps: list[Step] = Field(min_length=1, max_length=8)
    ttl_minutes: int = Field(ge=1, le=60)


class Event(Input):
    sample: Literal["demo-1", "demo-2", "demo-3"]


def record(row, actor, action, **details):
    row["audit"].append(dict(actor=str(actor.id), action=action, at=datetime.now(UTC), **details))


def current(rows, book):
    return next((r for r in reversed(rows) if r["book"] == book), None)


def checked(rows, book, version):
    row = current(rows, book)
    if not row or row["version"] != version:
        raise AppError(409, "stale", "Refresh the playbook version")
    if row["cancelled_by"]:
        raise AppError(409, "cancelled", "Proposal cancelled")
    if row.get("revoked_by"):
        raise AppError(409, "revoked", "Approval revoked")
    if datetime.now(UTC) >= row["expires"]:
        raise AppError(409, "expired", "Proposal expired")
    return row


@router.get("")
def center(actor: Reader, store: Store):
    rows = store.read(actor.organization_id)
    return dict(
        simulation_only=True,
        samples=samples,
        actor=str(actor.id),
        products={key: adapter.product for key, adapter in ADAPTERS.items()},
        write=bool({ADMIN, ANALYST}.intersection(actor.roles)),
        approve=ADMIN in actor.roles,
        versions=[dict(r, audit=r["audit"].copy(), runs=r["runs"].copy()) for r in rows],
    )


@router.post("")
def propose(plan: Plan, actor: Writer, store: Store):
    with store.edit(actor.organization_id) as rows:
        previous = current(rows, plan.book)
        if plan.base != (previous["version"] if previous else 0):
            raise AppError(409, "stale", "Refresh before proposing")
        if len(rows) >= 100:
            raise AppError(409, "full", "Sandbox history full")
        row = dict(
            **plan.model_dump(),
            version=plan.base + 1,
            author=str(actor.id),
            expires=datetime.now(UTC) + timedelta(minutes=plan.ttl_minutes),
            requires_approval=any(
                step.action not in {"local_case", "notification_draft"} for step in plan.steps
            ),
            cancelled_by=None,
            approved_by=None,
            revoked_by=None,
            runs={},
            audit=[],
        )
        record(row, actor, "proposed")
        rows.append(row)
        return {"version": row["version"]}


@router.post("/{book}/{version}/approve")
def approve(book: str, version: int, actor: Manager, store: Store):
    with store.edit(actor.organization_id) as rows:
        row = checked(rows, book, version)
        if not row["requires_approval"]:
            raise AppError(409, "local", "Local only")
        if row["author"] == str(actor.id):
            raise AppError(403, "independent", "Independent administrator required")
        if row["approved_by"]:
            raise AppError(409, "approved", "Already approved")
        row["approved_by"] = str(actor.id)
        record(row, actor, "approved")
        return {"status": "approved"}


@router.post("/{book}/{version}/revoke")
def revoke(book: str, version: int, actor: Manager, store: Store):
    with store.edit(actor.organization_id) as rows:
        row = checked(rows, book, version)
        if not row["approved_by"]:
            raise AppError(409, "pending", "No approval to revoke")
        row["revoked_by"] = str(actor.id)
        record(row, actor, "revoked")
        return {"status": "revoked"}


def evaluate(row, sample, remaining=None):
    trigger, scope, score = samples[sample]
    reasons = [
        key
        for key, failed in (
            ("trigger", trigger != row["trigger"]),
            ("scope", scope != row["scope"]),
            ("minimum", score < row["minimum"]),
        )
        if failed
    ]
    matched = not reasons
    timeline = []
    elapsed = 0
    budget = row["ttl_minutes"] * 60 if remaining is None else remaining
    if matched:
        for step in row["steps"]:
            action = step["action"]
            receipt = ADAPTERS[action].simulate(
                elapsed + step["seconds"] > budget,
                step.get("unavailable", False) or action == "simulate_failure",
            )
            if receipt["status"] != "simulated":
                return dict(
                    status=receipt["status"],
                    failure=dict(action=action, **receipt),
                    timeline=timeline,
                    duration_seconds=elapsed,
                    reasons=[],
                    undo=[s["action"] for s in reversed(timeline)],
                )
            timeline.append(dict(**step, offset_seconds=elapsed, **receipt))
            elapsed += step["seconds"]
    status = "simulated" if matched else "skipped"
    return dict(status=status, timeline=timeline, duration_seconds=elapsed, reasons=reasons)


def add_artifacts(result, book, version, sample):
    artifacts = []
    for index, step in enumerate(result["timeline"]):
        key = f"{book}-{version}-{sample}-{index}"
        if step["action"] == "local_case":
            artifacts.append(dict(id=key, kind="case", sample=sample, state="open"))
        elif step["action"] == "notification_draft":
            artifacts.append(
                dict(
                    id=key,
                    kind="draft",
                    state="unsent",
                    body=f"Synthetic review requested for {sample}",
                )
            )
    if artifacts:
        result["artifacts"] = artifacts


def compensated(run):
    return dict(
        run,
        status="rolled_back",
        undo=[s["action"] for s in reversed(run["timeline"])],
        artifacts=[dict(a, state="void") for a in run.get("artifacts", [])],
    )


def _utc(value):
    if not isinstance(value, str):
        raise ValueError("timestamp")
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() != timedelta(0):
        raise ValueError("timestamp")
    return parsed


def _actor_id(value):
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError("actor")


def decode_history(value) -> list[dict]:
    """Validate the stored document before it can affect simulation state."""
    import copy

    rows = []
    versions = {"containment": 0, "triage": 0}
    try:
        for raw in checked_document(value):
            fields = set(Plan.model_fields)
            extra = {
                "version",
                "author",
                "expires",
                "requires_approval",
                "cancelled_by",
                "approved_by",
                "revoked_by",
                "runs",
                "audit",
            }
            if not isinstance(raw, dict) or raw.keys() != fields | extra:
                raise ValueError("row")
            plan = Plan.model_validate({k: raw[k] for k in fields})
            version = raw["version"]
            if (
                type(version) is not int
                or plan.base != versions[plan.book]
                or version != plan.base + 1
            ):
                raise ValueError("version")
            versions[plan.book] = version
            _actor_id(raw["author"])
            for field in ("cancelled_by", "approved_by", "revoked_by"):
                if raw[field] is not None:
                    _actor_id(raw[field])
            approval = any(s.action not in {"local_case", "notification_draft"} for s in plan.steps)
            if (
                raw["requires_approval"] is not approval
                or raw["approved_by"] == raw["author"]
                or (raw["approved_by"] is not None and not approval)
                or (raw["revoked_by"] is not None and raw["approved_by"] is None)
            ):
                raise ValueError("approval")
            expires = _utc(raw["expires"])
            runs, audit = raw["runs"], raw["audit"]
            if (
                not isinstance(runs, dict)
                or not runs.keys() <= samples.keys()
                or not isinstance(audit, list)
                or not 1 <= len(audit) <= 10
                or (approval and runs and raw["approved_by"] is None)
            ):
                raise ValueError("history")
            expected_audit: set[tuple[str, str | None]] = {("proposed", None)}
            for field, transition in (
                ("approved_by", "approved"),
                ("revoked_by", "revoked"),
                ("cancelled_by", "cancelled"),
            ):
                if raw[field] is not None:
                    expected_audit.add((transition, None))
            audit_actors = {
                "proposed": raw["author"],
                "approved": raw["approved_by"],
                "revoked": raw["revoked_by"],
                "cancelled": raw["cancelled_by"],
            }
            for sample, run in runs.items():
                if not isinstance(run, dict):
                    raise ValueError("run")
                # Reconstruct the only possible synthetic receipts from the immutable plan.
                # Timeout is possible at each cumulative step offset as the TTL elapses.
                budgets = {0, plan.ttl_minutes * 60}
                elapsed = 0
                for step in plan.steps:
                    elapsed += step.seconds
                    budgets.add(elapsed)
                candidates = []
                for budget in budgets:
                    result = evaluate(raw, sample, budget)
                    if result["status"] == "simulated":
                        add_artifacts(result, plan.book, version, sample)
                    candidates.append(result)
                    if result["status"] == "simulated":
                        candidates.append(compensated(result))
                import json

                encoded = json.dumps(run, sort_keys=True)
                if not any(
                    encoded == json.dumps(candidate, sort_keys=True) for candidate in candidates
                ):
                    raise ValueError("receipt")
                if run["status"] == "rolled_back":
                    expected_audit |= {("simulated", sample), ("rolled_back", sample)}
                else:
                    expected_audit.add((run["status"], sample))
            seen = set()
            for entry in audit:
                if not isinstance(entry, dict):
                    raise ValueError("audit")
                action = entry.get("action")
                sample = entry.get("sample")
                if not isinstance(action, str) or (
                    sample is not None and not isinstance(sample, str)
                ):
                    raise ValueError("audit action")
                is_run = sample is not None
                keys = {"action", "actor", "at"} | ({"sample", "attempts"} if is_run else set())
                if entry.keys() != keys or (action, sample) not in expected_audit:
                    raise ValueError("audit")
                expected_audit.remove((action, sample))
                if (
                    (action != "proposed" and ("proposed", None) not in seen)
                    or (action == "revoked" and ("approved", None) not in seen)
                    or (
                        is_run
                        and action != "rolled_back"
                        and (
                            ("cancelled", None) in seen
                            or ("revoked", None) in seen
                            or (approval and ("approved", None) not in seen)
                        )
                    )
                    or (action == "rolled_back" and ("simulated", sample) not in seen)
                ):
                    raise ValueError("audit order")
                seen.add((action, sample))
                _actor_id(entry["actor"])
                when = _utc(entry["at"])
                if not is_run:
                    if entry["actor"] != audit_actors[action]:
                        raise ValueError("audit actor")
                    if action == "proposed" and not timedelta(0) <= expires - when <= timedelta(
                        minutes=plan.ttl_minutes
                    ):
                        raise ValueError("expiry")
                else:
                    run = runs[sample]
                    attempts = (
                        [
                            dict(
                                product=s["product"], action=s["compensation"], status="rolled_back"
                            )
                            for s in reversed(run["timeline"])
                        ]
                        if action == "rolled_back"
                        else [
                            dict(product=s["product"], action=s["action"], status=s["status"])
                            for s in run["timeline"]
                        ]
                        + ([run["failure"]] if "failure" in run else [])
                    )
                    if entry["attempts"] != attempts:
                        raise ValueError("audit attempts")
            if expected_audit or audit[0]["action"] != "proposed":
                raise ValueError("audit")
            rows.append(dict(copy.deepcopy(raw), expires=expires))
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise invalid_history() from None
    return rows


@router.post("/preview")
def preview(plan: Plan, actor: Writer):
    draft = plan.model_dump()
    return {sample: evaluate(draft, sample) for sample in samples}


@router.post("/{book}/{version}/simulate")
def simulate(book: str, version: int, event: Event, actor: Writer, store: Store):
    with store.edit(actor.organization_id) as rows:
        row = checked(rows, book, version)
        if row["requires_approval"] and row["approved_by"] in (None, row["author"]):
            raise AppError(409, "pending", "Independent approval required")
        if event.sample in row["runs"]:
            return row["runs"][event.sample]
        result = evaluate(row, event.sample, (row["expires"] - datetime.now(UTC)).total_seconds())
        if result["status"] == "simulated":
            add_artifacts(result, book, version, event.sample)
        row["runs"][event.sample] = result
        attempts = [
            dict(product=s["product"], action=s["action"], status=s["status"])
            for s in result["timeline"]
        ]
        if "failure" in result:
            attempts.append(result["failure"])
        record(row, actor, result["status"], sample=event.sample, attempts=attempts)
        return result


@router.post("/{book}/{version}/cancel")
def cancel(book: str, version: int, actor: Writer, store: Store):
    with store.edit(actor.organization_id) as rows:
        row = current(rows, book)
        if not row or row["version"] != version:
            raise AppError(409, "stale", "Refresh before cancelling")
        if row["author"] != str(actor.id) and ADMIN not in actor.roles:
            raise AppError(403, "owner", "Author or administrator required")
        if not row["cancelled_by"]:
            checked(rows, book, version)
            row["cancelled_by"] = str(actor.id)
            record(row, actor, "cancelled")
        return {"status": "cancelled"}


@router.post("/{book}/{version}/rollback")
def rollback(book: str, version: int, event: Event, actor: Writer, store: Store):
    # Compensation stays available after expiry, cancellation or replacement.
    with store.edit(actor.organization_id) as rows:
        row = next(
            (r for r in rows if r["book"] == book and r["version"] == version),
            None,
        )
        if row is None:
            raise AppError(409, "invalid_run", "No successful simulation")
        run = row["runs"].get(event.sample)
        if not run or run["status"] not in ("simulated", "rolled_back"):
            raise AppError(409, "invalid_run", "No successful simulation")
        if ADMIN not in actor.roles and (
            row["requires_approval"] or row["author"] != str(actor.id)
        ):
            raise AppError(403, "owner", "Administrator required")
        if run["status"] == "simulated":
            run = compensated(run)
            row["runs"][event.sample] = run
            record(
                row,
                actor,
                "rolled_back",
                sample=event.sample,
                attempts=[
                    dict(product=s["product"], action=s["compensation"], status="rolled_back")
                    for s in reversed(run["timeline"])
                ],
            )
        return run
