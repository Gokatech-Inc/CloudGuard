from pydantic import BaseModel
from datetime import datetime
from typing import Optional, List


class AccountCreate(BaseModel):
    account_name: str
    provider: str
    account_id: str
    region: str = "us-east-1"


class AccountOut(BaseModel):
    id: str
    account_name: str
    provider: str
    account_id: str
    region: str
    posture_score: float
    created_at: datetime

    class Config:
        from_attributes = True


class ScanOut(BaseModel):
    id: str
    account_id: str
    status: str
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    posture_score: float
    scan_duration_seconds: float
    completed_at: Optional[datetime]
    created_at: datetime

    class Config:
        from_attributes = True


class FindingOut(BaseModel):
    id: str
    scan_id: str
    service: str
    resource_id: str
    rule_id: str
    title: str
    description: str
    severity: str
    framework: str
    control_id: str
    created_at: datetime

    class Config:
        from_attributes = True


class RemediationOut(BaseModel):
    id: str
    finding_id: str
    explanation: str
    business_impact: str
    cli_steps: str
    terraform_fix: Optional[str]
    prevention_guidelines: str
    generated_at: datetime

    class Config:
        from_attributes = True


class PostureOut(BaseModel):
    account_id: str
    current_score: float
    score_trend: str
    critical_findings: int
    high_findings: int
    compliance_gap_pct: float
    assessment: str
