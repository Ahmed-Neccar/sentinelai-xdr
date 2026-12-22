"""Single-process development sandbox. No response dispatcher or device identifiers."""

from datetime import UTC, datetime, timedelta
from threading import Lock
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import require_roles
from app.core.errors import AppError
from app.core.permissions import ADMIN, ANALYST, AUDITOR
from app.schemas.common import TokenUser

from .adapters import ADAPTERS

router = APIRouter(prefix="/automation", tags=["automation"])
Reader = Annotated[TokenUser, Depends(require_roles(ADMIN, ANALYST, AUDITOR))]
Writer = Annotated[TokenUser, Depends(require_roles(ADMIN, ANALYST))]
Manager = Annotated[TokenUser, Depends(require_roles(ADMIN))]
lock = Lock()
history: dict[UUID, list[dict]] = {}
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


def current(actor, book):
    return next(
        (r for r in reversed(history.get(actor.organization_id, [])) if r["book"] == book), None
    )


def checked(actor, book, version):
    row = current(actor, book)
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
def center(actor: Reader):
    with lock:
        return dict(
            simulation_only=True,
            samples=samples,
            actor=str(actor.id),
            products={key: adapter.product for key, adapter in ADAPTERS.items()},
            write=bool({ADMIN, ANALYST}.intersection(actor.roles)),
            approve=ADMIN in actor.roles,
            versions=[
                dict(r, audit=r["audit"].copy(), runs=r["runs"].copy())
                for r in history.get(actor.organization_id, [])
            ],
        )


@router.post("")
def propose(plan: Plan, actor: Writer):
    with lock:
        previous = current(actor, plan.book)
        if plan.base != (previous["version"] if previous else 0):
            raise AppError(409, "stale", "Refresh before proposing")
        rows = history.setdefault(actor.organization_id, [])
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
def approve(book: str, version: int, actor: Manager):
    with lock:
        row = checked(actor, book, version)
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
def revoke(book: str, version: int, actor: Manager):
    with lock:
        row = checked(actor, book, version)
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


@router.post("/preview")
def preview(plan: Plan, actor: Writer):
    draft = plan.model_dump()
    return {sample: evaluate(draft, sample) for sample in samples}


@router.post("/{book}/{version}/simulate")
def simulate(book: str, version: int, event: Event, actor: Writer):
    with lock:
        row = checked(actor, book, version)
        if row["requires_approval"] and row["approved_by"] in (None, row["author"]):
            raise AppError(409, "pending", "Independent approval required")
        if event.sample in row["runs"]:
            return row["runs"][event.sample]
        result = evaluate(row, event.sample, (row["expires"] - datetime.now(UTC)).total_seconds())
        if result["status"] == "simulated":
            artifacts = []
            for index, step in enumerate(result["timeline"]):
                key = f"{book}-{version}-{event.sample}-{index}"
                if step["action"] == "local_case":
                    artifacts.append(dict(id=key, kind="case", sample=event.sample, state="open"))
                elif step["action"] == "notification_draft":
                    artifacts.append(
                        dict(
                            id=key,
                            kind="draft",
                            state="unsent",
                            body=f"Synthetic review requested for {event.sample}",
                        )
                    )
            if artifacts:
                result["artifacts"] = artifacts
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
def cancel(book: str, version: int, actor: Writer):
    with lock:
        row = current(actor, book)
        if not row or row["version"] != version:
            raise AppError(409, "stale", "Refresh before cancelling")
        if row["author"] != str(actor.id) and ADMIN not in actor.roles:
            raise AppError(403, "owner", "Author or administrator required")
        if not row["cancelled_by"]:
            checked(actor, book, version)
            row["cancelled_by"] = str(actor.id)
            record(row, actor, "cancelled")
        return {"status": "cancelled"}


@router.post("/{book}/{version}/rollback")
def rollback(book: str, version: int, event: Event, actor: Writer):
    # Compensation stays available after expiry, cancellation or replacement.
    with lock:
        row = next(
            (
                r
                for r in history.get(actor.organization_id, [])
                if r["book"] == book and r["version"] == version
            ),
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
            run = dict(
                run,
                status="rolled_back",
                undo=[s["action"] for s in reversed(run["timeline"])],
                artifacts=[dict(a, state="void") for a in run.get("artifacts", [])],
            )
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
