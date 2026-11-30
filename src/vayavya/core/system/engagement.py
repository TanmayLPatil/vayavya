"""Opening an engagement: the one place that decides which campaign a run belongs to.

This logic has now been wrong three separate times, each time in a different
surface, and each fix was applied only where I was looking:

- CLI fresh runs shared a campaign when started in the same minute (name-matched).
- CLI `--resume` started a *new* campaign, splitting one engagement across two.
- The server shared a campaign for runs started in the same minute, because it had
  its own copy of the same name-matched logic.
- The console used a fixed name per directory, so every session there shared one.

The pattern is not that the code was hard — it is that four call sites each decided
independently. A property belongs to the model, not to a caller, so the decision
lives here and the surfaces ask.

The rule:

- **A fresh run or session is a new engagement.** Always a new campaign.
- **A resumed session continues its engagement.** It carries a `campaign_id`.
- **An explicitly named campaign is honoured**, because a caller may be adding to an
  engagement it already chose.
"""

from __future__ import annotations

import time
from typing import Any

from .models import Campaign
from .store import FindingsStore


def open_engagement(
    store: FindingsStore,
    *,
    scope: Any = None,
    task: str = "",
    persona_id: str = "",
    campaign_id: str = "",
    label: str = "Run",
) -> Campaign:
    """Return the campaign this run belongs to, creating it when it is new.

    `campaign_id` continues an existing engagement (a resumed session, or a caller
    that chose a campaign). Everything else starts a fresh one.
    """
    if campaign_id:
        existing = store.get_campaign(campaign_id)
        if existing is not None:
            existing.updated_at = time.time()
            return existing

    campaign = Campaign.create(
        name=f"{label} {time.strftime('%Y-%m-%d %H:%M:%S')}",
        engagement=(getattr(scope, "engagement", "") if scope else "") or "local-sandbox",
        client=(getattr(scope, "client", "") if scope else ""),
        operator=(getattr(scope, "operator", "") if scope else ""),
        objective=task[:200],
        persona=persona_id,
        scope_summary=scope.describe() if scope else "",
    )
    store.create_campaign(campaign)
    return campaign


def attach_engagement(
    agent: Any,
    store: FindingsStore,
    *,
    task: str = "",
    persona_id: str = "",
    campaign_id: str = "",
    label: str = "Run",
) -> Campaign:
    """Open the engagement and wire the agent for it.

    Attaches `record_finding` / `list_findings` (which need the campaign id, so they
    cannot exist before it), binds the campaign to the audit log this run writes, and
    records the campaign on the session so a resume finds it again.

    Idempotent per agent: attaching twice will not duplicate tools.
    """
    from ..tools.findings import ListFindingsTool, RecordFindingTool

    campaign = open_engagement(
        store,
        scope=getattr(agent, "scope", None),
        task=task,
        persona_id=persona_id,
        campaign_id=campaign_id,
        label=label,
    )

    existing = set()
    try:
        existing = set(agent.tools.names())
    except Exception:  # noqa: BLE001
        pass

    if "record_finding" not in existing:
        agent.tools.add(RecordFindingTool(store, campaign.id))
    if "list_findings" not in existing:
        agent.tools.add(ListFindingsTool(store, campaign.id))

    audit = getattr(agent, "audit", None)
    if audit is not None:
        store.set_campaign_audit_log(campaign.id, str(audit.path))

    session = getattr(agent, "session", None)
    if session is not None and hasattr(session, "meta"):
        session.meta.campaign_id = campaign.id
        try:
            session.store.save_meta(session.meta)
        except Exception:  # noqa: BLE001 - a session write must not break the run
            pass

    return campaign
