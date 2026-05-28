import random
from datetime import datetime
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.security import CloudAccount, SecurityScan, SecurityFinding
from app.core.config import settings


FINDING_TEMPLATES = [
    {
        "service": "S3", "rule_id": "CIS-2.1.1", "title": "S3 bucket public access not blocked",
        "description": "The S3 bucket does not have public access blocked, exposing data to the internet.",
        "severity": "CRITICAL", "framework": "CIS", "control_id": "2.1.1",
    },
    {
        "service": "S3", "rule_id": "CIS-2.1.2", "title": "S3 bucket server-side encryption not enabled",
        "description": "S3 bucket lacks default encryption, risking data exposure at rest.",
        "severity": "HIGH", "framework": "CIS", "control_id": "2.1.2",
    },
    {
        "service": "EC2", "rule_id": "CIS-5.2", "title": "Security group allows unrestricted SSH access",
        "description": "EC2 security group allows inbound SSH (port 22) from 0.0.0.0/0.",
        "severity": "CRITICAL", "framework": "CIS", "control_id": "5.2",
    },
    {
        "service": "EC2", "rule_id": "SOC2-CC6.6", "title": "EBS volume not encrypted",
        "description": "EC2 EBS volume is not encrypted, violating data protection requirements.",
        "severity": "HIGH", "framework": "SOC2", "control_id": "CC6.6",
    },
    {
        "service": "IAM", "rule_id": "CIS-1.4", "title": "Root account has active access keys",
        "description": "AWS root account has active access keys which should not be used for daily operations.",
        "severity": "CRITICAL", "framework": "CIS", "control_id": "1.4",
    },
    {
        "service": "IAM", "rule_id": "CIS-1.10", "title": "MFA not enabled for IAM users with console access",
        "description": "IAM users with console access do not have MFA enabled.",
        "severity": "HIGH", "framework": "CIS", "control_id": "1.10",
    },
    {
        "service": "RDS", "rule_id": "PCI_DSS-8.3", "title": "RDS instance is publicly accessible",
        "description": "RDS database instance is configured with publicly accessible endpoint.",
        "severity": "CRITICAL", "framework": "PCI_DSS", "control_id": "8.3",
    },
    {
        "service": "RDS", "rule_id": "HIPAA-RA.3", "title": "RDS encryption at rest not enabled",
        "description": "RDS instance storage is not encrypted, violating HIPAA data protection requirements.",
        "severity": "HIGH", "framework": "HIPAA", "control_id": "RA.3",
    },
    {
        "service": "LAMBDA", "rule_id": "SOC2-CC6.1", "title": "Lambda function URL has unauthenticated access",
        "description": "Lambda function URL is configured without authentication, allowing public invocation.",
        "severity": "HIGH", "framework": "SOC2", "control_id": "CC6.1",
    },
    {
        "service": "EC2", "rule_id": "CIS-4.1", "title": "Unused security groups present",
        "description": "Security groups exist that are not attached to any EC2 instances, increasing attack surface.",
        "severity": "MEDIUM", "framework": "CIS", "control_id": "4.1",
    },
    {
        "service": "S3", "rule_id": "SOC2-CC6.7", "title": "S3 bucket versioning not enabled",
        "description": "S3 bucket versioning is disabled, preventing data recovery from accidental deletion.",
        "severity": "MEDIUM", "framework": "SOC2", "control_id": "CC6.7",
    },
    {
        "service": "IAM", "rule_id": "CIS-1.16", "title": "IAM policies allow full administrative privileges",
        "description": "IAM policies grant full (*:*) administrative privileges without least privilege.",
        "severity": "HIGH", "framework": "CIS", "control_id": "1.16",
    },
]

RESOURCE_ID_TEMPLATES = {
    "S3": "arn:aws:s3:::{}",
    "EC2": "arn:aws:ec2:us-east-1::instance/{}",
    "IAM": "arn:aws:iam:::user/{}",
    "RDS": "arn:aws:rds:us-east-1::db:{}",
    "LAMBDA": "arn:aws:lambda:us-east-1::function:{}",
}


def _generate_resource_id(service: str, seed: int) -> str:
    random.seed(seed)
    resources = {
        "S3": ["prod-data-bucket", "backup-store", "logs-archive", "analytics-raw"],
        "EC2": ["i-0abc123def456", "i-0def789abc012", "i-0ghi345jkl678"],
        "IAM": ["svc-account", "deploy-user", "ci-cd-user"],
        "RDS": ["prod-db-01", "analytics-db", "reporting-db"],
        "LAMBDA": ["data-processor", "api-handler", "event-router"],
    }
    return random.choice(resources.get(service, ["resource-001"]))


def _compute_posture_score(critical: int, high: int, medium: int, low: int) -> float:
    penalty = (
        critical * settings.CRITICAL_SCORE_WEIGHT
        + high * settings.HIGH_SCORE_WEIGHT
        + medium * settings.MEDIUM_SCORE_WEIGHT
    )
    return round(max(0.0, 100.0 - penalty), 1)


async def run_security_scan(account_id: str, db: AsyncSession) -> SecurityScan:
    result = await db.execute(select(CloudAccount).where(CloudAccount.id == account_id))
    account = result.scalar_one_or_none()
    if not account:
        raise ValueError(f"Account {account_id} not found")

    # Deterministic subset of findings based on account
    seed = hash(account_id) % 10000
    random.seed(seed)
    selected = random.sample(FINDING_TEMPLATES, k=random.randint(4, len(FINDING_TEMPLATES)))

    scan = SecurityScan(account_id=account_id, status="RUNNING")
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    findings = []
    for i, template in enumerate(selected):
        resource_id = _generate_resource_id(template["service"], seed + i)
        finding = SecurityFinding(
            scan_id=scan.id,
            account_id=account_id,
            service=template["service"],
            resource_id=resource_id,
            rule_id=template["rule_id"],
            title=template["title"],
            description=template["description"],
            severity=template["severity"],
            framework=template["framework"],
            control_id=template["control_id"],
        )
        db.add(finding)
        findings.append(finding)

    critical = sum(1 for f in findings if f.severity == "CRITICAL")
    high = sum(1 for f in findings if f.severity == "HIGH")
    medium = sum(1 for f in findings if f.severity == "MEDIUM")
    low = sum(1 for f in findings if f.severity == "LOW")
    posture = _compute_posture_score(critical, high, medium, low)

    scan.status = "COMPLETED"
    scan.total_findings = len(findings)
    scan.critical_count = critical
    scan.high_count = high
    scan.medium_count = medium
    scan.low_count = low
    scan.posture_score = posture
    scan.scan_duration_seconds = round(random.uniform(12.0, 45.0), 1)
    scan.completed_at = datetime.utcnow()

    account.posture_score = posture
    await db.commit()
    await db.refresh(scan)
    return scan
