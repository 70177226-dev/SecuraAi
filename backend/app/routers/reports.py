"""Daily security report generation and retrieval routes."""

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.analytics import (
    get_attack_type_breakdown,
    get_stats_summary,
    get_top_attackers,
    list_incidents_summary,
)
from app.auth import get_current_user, require_admin
from app.db import get_db
from app.llm import ask_llm
from app.models import BlockedIP, Report, User
from app.schemas import ReportOut

router = APIRouter(prefix="/report", tags=["Reports"])


def _build_report_context(db: Session) -> Dict[str, Any]:
    stats = get_stats_summary(db, period="24h")
    breakdown = get_attack_type_breakdown(db, period="24h")
    top_attackers = get_top_attackers(db, limit=10, period="24h")
    high_incs = list_incidents_summary(db, severity="High", limit=15)
    crit_incs = list_incidents_summary(db, severity="Critical", limit=15)
    blocked = db.query(BlockedIP).order_by(BlockedIP.blocked_at.desc()).all()

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_events": stats["total_events_24h"],
        "total_detected_attacks": stats["total_attacks_24h"],
        "open_incidents": stats["open_incidents"],
        "threat_level": stats["threat_level"],
        "attack_breakdown": breakdown,
        "top_attackers": top_attackers,
        "high_and_critical_incidents": crit_incs + high_incs,
        "blocked_ips": [
            {"ip": b.ip, "reason": b.reason, "blocked_by": b.blocked_by}
            for b in blocked
        ],
    }


def _template_daily_report(ctx: Dict[str, Any]) -> str:
    breakdown_lines = (
        "\n".join(
            f"- **{row['attack_type']}**: {row['count']} event(s)"
            for row in ctx["attack_breakdown"]
        )
        or "- No attack events detected in the last 24 hours."
    )
    attacker_lines = (
        "\n".join(
            f"- `{a['source_ip']}` ({a['country']}): {a['attack_count']} attacks "
            f"[{a['top_attack_type']}] (blocked={a['is_blocked']})"
            for a in ctx["top_attackers"][:5]
        )
        or "- None recorded."
    )
    hc_lines = (
        "\n".join(
            f"- Incident #{i['id']}: **{i['severity']}** `{i['attack_type']}` from "
            f"`{i['source_ip']}` ({i['event_count']} events, status={i['status']})"
            for i in ctx["high_and_critical_incidents"][:10]
        )
        or "- No High or Critical incidents recorded."
    )
    blocked_lines = (
        "\n".join(
            f"- `{b['ip']}` — {b['reason']} (by {b['blocked_by'] or 'admin'})"
            for b in ctx["blocked_ips"]
        )
        or "- No IPs currently in the simulated blocklist."
    )

    recommendations: List[str] = [
        "Monitor repeat offending synthetic IPs and apply simulated blocks to unmitigated High/Critical sources.",
        "Ensure parameterized SQL queries, output escaping, and strict path allowlists on web endpoints.",
        "Enforce strong passwords, MFA, and rate limiting on login and search routes.",
    ]
    if ctx["total_detected_attacks"] == 0:
        recommendations.insert(
            0, "Traffic is currently clean; continue continuous monitoring and keep baseline ML model updated."
        )

    rec_lines = "\n".join(f"- {r}" for r in recommendations)
    return (
        f"# SecuraAI Daily Security Report\n"
        f"*Generated: {ctx['generated_at']}*\n\n"
        f"## 1. Executive Summary\n"
        f"- **Current Threat Level**: {ctx['threat_level']}\n"
        f"- **Total Events (24h)**: {ctx['total_events']}\n"
        f"- **Total Detected Attacks (24h)**: {ctx['total_detected_attacks']}\n"
        f"- **Open Incidents**: {ctx['open_incidents']}\n\n"
        f"## 2. Attack Breakdown\n{breakdown_lines}\n\n"
        f"## 3. Top Attackers\n{attacker_lines}\n\n"
        f"## 4. High & Critical Incidents\n{hc_lines}\n\n"
        f"## 5. Simulated Blocked IPs\n{blocked_lines}\n\n"
        f"## 6. Security Recommendations\n{rec_lines}\n"
    )


def create_daily_report(db: Session) -> Tuple[Report, bool]:
    """Aggregate DB stats, generate report via OpenAI or template, and save to DB."""
    ctx = _build_report_context(db)

    system_prompt = (
        "You are a senior SOC analyst writing a concise, professional Daily Security Report "
        "in Markdown for a small business or university SOC demonstration. Include all sections: "
        "Executive Summary (total events, total attacks, threat level), Attack Breakdown, Top Attackers, "
        "High and Critical Incidents, Simulated Blocked IPs, and actionable Security Recommendations. "
        "Use ONLY the exact statistics provided in the JSON input; never invent numbers."
    )
    llm_res = ask_llm(
        system=system_prompt,
        messages=[
            {
                "role": "user",
                "content": "Generate the daily security report from these verified stats:\n"
                + json.dumps(ctx, default=str),
            }
        ],
    )

    used_llm = bool(llm_res.used_llm and llm_res.text)
    content = llm_res.text if used_llm and llm_res.text else _template_daily_report(ctx)

    report = Report(content=content)
    db.add(report)
    db.commit()
    db.refresh(report)
    return report, used_llm


@router.get("/daily", response_model=ReportOut)
def get_daily_report(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> ReportOut:
    """Fetch the latest saved daily security report (or generate an initial one)."""
    latest = db.query(Report).order_by(Report.created_at.desc(), Report.id.desc()).first()
    if latest is not None:
        return ReportOut(
            id=latest.id,
            created_at=latest.created_at,
            content=latest.content,
            used_llm=False,
        )
    report, used_llm = create_daily_report(db)
    return ReportOut(
        id=report.id,
        created_at=report.created_at,
        content=report.content,
        used_llm=used_llm,
    )


@router.post("/generate", response_model=ReportOut)
def generate_daily_report_route(
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
) -> ReportOut:
    """Generate and persist a fresh daily security report (admin only)."""
    report, used_llm = create_daily_report(db)
    return ReportOut(
        id=report.id,
        created_at=report.created_at,
        content=report.content,
        used_llm=used_llm,
    )
