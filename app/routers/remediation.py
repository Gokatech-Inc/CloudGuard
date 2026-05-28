from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.database import get_db
from app.models.security import RemediationPlaybook, SecurityScan, SecurityFinding, CloudAccount
from app.models.user import User
from app.schemas.security import RemediationOut, PostureOut
from app.core.dependencies import get_current_user
from app.services.remediation_service import generate_remediation

router = APIRouter(prefix="/api/v1", tags=["remediation"])


@router.post("/remediation/{finding_id}", response_model=RemediationOut)
async def create_remediation(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    try:
        return await generate_remediation(finding_id, db)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/compliance/{account_id}")
async def compliance_report(
    account_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    scans = await db.execute(
        select(SecurityScan)
        .where(SecurityScan.account_id == account_id)
        .order_by(SecurityScan.created_at.desc())
        .limit(1)
    )
    scan = scans.scalars().first()
    if not scan:
        raise HTTPException(status_code=404, detail="No scans found")

    findings_result = await db.execute(
        select(SecurityFinding).where(SecurityFinding.scan_id == scan.id)
    )
    findings = findings_result.scalars().all()

    by_framework: dict = {}
    for f in findings:
        fw = f.framework
        if fw not in by_framework:
            by_framework[fw] = {"total": 0, "critical": 0, "high": 0, "controls": []}
        by_framework[fw]["total"] += 1
        if f.severity == "CRITICAL":
            by_framework[fw]["critical"] += 1
        if f.severity == "HIGH":
            by_framework[fw]["high"] += 1
        by_framework[fw]["controls"].append(f.control_id)

    return {
        "account_id": account_id,
        "scan_id": scan.id,
        "posture_score": scan.posture_score,
        "framework_breakdown": by_framework,
    }


@router.get("/posture/{account_id}", response_model=PostureOut)
async def posture_score(
    account_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(select(CloudAccount).where(CloudAccount.id == account_id))
    account = result.scalar_one_or_none()
    if not account:
        raise HTTPException(status_code=404, detail="Account not found")

    scans_result = await db.execute(
        select(SecurityScan)
        .where(SecurityScan.account_id == account_id)
        .order_by(SecurityScan.created_at.desc())
        .limit(2)
    )
    scans = scans_result.scalars().all()
    current_score = scans[0].posture_score if scans else 100.0
    prev_score = scans[1].posture_score if len(scans) > 1 else current_score

    trend = "IMPROVING" if current_score > prev_score else "DEGRADING" if current_score < prev_score else "STABLE"

    latest = scans[0] if scans else None
    critical = latest.critical_count if latest else 0
    high = latest.high_count if latest else 0
    total = latest.total_findings if latest else 0
    gap_pct = round((critical + high) / max(total, 1) * 100, 1)

    if current_score >= 85:
        assessment = "Strong security posture — maintain current controls"
    elif current_score >= 65:
        assessment = "Moderate risk — address critical and high findings promptly"
    else:
        assessment = "High risk — immediate remediation required for critical findings"

    return {
        "account_id": account_id,
        "current_score": current_score,
        "score_trend": trend,
        "critical_findings": critical,
        "high_findings": high,
        "compliance_gap_pct": gap_pct,
        "assessment": assessment,
    }
