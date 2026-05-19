"""HTTP endpoints.

Week 3: All four scanners (DNS, TLS, Headers, Email) run in parallel via
asyncio.gather. Scoring is still a provisional severity-penalty model;
Week 4 replaces it with the deterministic weights.yaml engine, and Week 5
adds the AI summary on top of these findings.
"""
from __future__ import annotations

import asyncio
import uuid

from fastapi import APIRouter

from app.api.schemas import Finding, ScanRequest, ScanResponse, VersionInfo
from app.config import settings
from app.scanners.dns_scanner import scan_dns
from app.scanners.email_scanner import scan_email
from app.scanners.header_scanner import scan_headers
from app.scanners.tls_scanner import scan_tls

router = APIRouter()


# Provisional severity weights — replaced by the real scoring engine in Week 4.
_PENALTY = {"critical": 25, "high": 12, "medium": 6, "low": 2, "info": 0}


def _provisional_grade(score: int) -> str:
    for threshold, grade in [(95, "A+"), (85, "A"), (75, "B"), (60, "C"), (40, "D")]:
        if score >= threshold:
            return grade
    return "F"


@router.get("/health")
def health():
    return {"status": "ok", "version": settings.app_version}


@router.post("/scan", response_model=ScanResponse)
async def scan(req: ScanRequest) -> ScanResponse:
    # Run all four scanners concurrently. return_exceptions so one failure
    # doesn't kill the rest — we'll convert any exception into a failed check.
    dns_res, tls_res, headers_res, email_res = await asyncio.gather(
        scan_dns(req.domain),
        scan_tls(req.domain),
        scan_headers(req.domain),
        scan_email(req.domain),
        return_exceptions=True,
    )

    all_checks = []
    for res in (dns_res, tls_res, headers_res, email_res):
        if isinstance(res, list):
            all_checks.extend(res)
        elif isinstance(res, Exception):
            all_checks.append({
                "id": "scan.error", "category": "dns",
                "title": "Scanner crashed", "passed": False, "severity": "low",
                "evidence": f"{res.__class__.__name__}: {res}", "remediation": "",
            })

    # Provisional scoring — Week 4 replaces with weights.yaml.
    score = 100
    for c in all_checks:
        if not c["passed"]:
            score -= _PENALTY.get(c["severity"], 0)
    score = max(0, min(100, score))
    grade = _provisional_grade(score)

    findings = [
        Finding(
            id=c["id"], category=c["category"], title=c["title"],
            severity=c["severity"], passed=c["passed"],
            evidence=c["evidence"], remediation=c["remediation"],
        )
        for c in all_checks
    ]

    failed = sum(1 for c in all_checks if not c["passed"])
    summary = (
        f"DNS + TLS + Headers + Email scan complete for {req.domain}. "
        f"{failed} issue(s) found out of {len(all_checks)} checks."
    )

    return ScanResponse(
        scan_id=str(uuid.uuid4()),
        domain=req.domain,
        score=score,
        grade=grade,
        summary=summary,
        findings=findings,
        version=VersionInfo(app=settings.app_version, model=settings.openai_model),
    )
