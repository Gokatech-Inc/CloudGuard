from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.database import get_db
from app.models.security import CloudAccount, SecurityScan, SecurityFinding
from app.models.user import User
from app.schemas.security import AccountCreate, AccountOut, ScanOut, FindingOut
from app.core.dependencies import get_current_user, require_admin
from app.services.scanner_service import run_security_scan

router = APIRouter(prefix="/api/v1", tags=["scans"])


@router.post("/accounts", response_model=AccountOut, status_code=201)
async def register_account(
    data: AccountCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    account = CloudAccount(**data.model_dump(), registered_by=current_user.id)
    db.add(account)
    await db.commit()
    await db.refresh(account)
    return account


@router.post("/scans/{account_id}", response_model=ScanOut)
async def trigger_scan(
    account_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    try:
        return await run_security_scan(account_id, db)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/scans/{account_id}", response_model=list[ScanOut])
async def get_scans(
    account_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
):
    result = await db.execute(
        select(SecurityScan)
        .where(SecurityScan.account_id == account_id)
        .order_by(SecurityScan.created_at.desc())
        .limit(10)
    )
    return result.scalars().all()


@router.get("/scans/{account_id}/findings", response_model=list[FindingOut])
async def get_findings(
    account_id: str,
    severity: str = None,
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
        raise HTTPException(status_code=404, detail="No scans found for this account")

    query = select(SecurityFinding).where(SecurityFinding.scan_id == scan.id)
    if severity:
        query = query.where(SecurityFinding.severity == severity)
    result = await db.execute(query.order_by(SecurityFinding.severity))
    return result.scalars().all()
