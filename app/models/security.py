import uuid
from datetime import datetime
from sqlalchemy import String, Float, DateTime, Text, Integer, Boolean, JSON, func, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base


class CloudAccount(Base):
    __tablename__ = "cloud_accounts"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    account_name: Mapped[str] = mapped_column(String, nullable=False)
    provider: Mapped[str] = mapped_column(String, nullable=False)  # AWS, AZURE, GCP
    account_id: Mapped[str] = mapped_column(String, nullable=False)
    region: Mapped[str] = mapped_column(String, default="us-east-1")
    posture_score: Mapped[float] = mapped_column(Float, default=100.0)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    registered_by: Mapped[str] = mapped_column(String, ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

    scans: Mapped[list["SecurityScan"]] = relationship("SecurityScan", back_populates="account")


class SecurityScan(Base):
    __tablename__ = "security_scans"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    account_id: Mapped[str] = mapped_column(String, ForeignKey("cloud_accounts.id"), nullable=False)
    status: Mapped[str] = mapped_column(String, default="PENDING")  # PENDING, RUNNING, COMPLETED, FAILED
    total_findings: Mapped[int] = mapped_column(Integer, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, default=0)
    high_count: Mapped[int] = mapped_column(Integer, default=0)
    medium_count: Mapped[int] = mapped_column(Integer, default=0)
    low_count: Mapped[int] = mapped_column(Integer, default=0)
    posture_score: Mapped[float] = mapped_column(Float, default=100.0)
    scan_duration_seconds: Mapped[float] = mapped_column(Float, default=0.0)
    completed_at: Mapped[datetime] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

    account: Mapped["CloudAccount"] = relationship("CloudAccount", back_populates="scans")
    findings: Mapped[list["SecurityFinding"]] = relationship("SecurityFinding", back_populates="scan")


class SecurityFinding(Base):
    __tablename__ = "security_findings"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    scan_id: Mapped[str] = mapped_column(String, ForeignKey("security_scans.id"), nullable=False)
    account_id: Mapped[str] = mapped_column(String, nullable=False)
    service: Mapped[str] = mapped_column(String, nullable=False)  # S3, EC2, IAM, RDS, LAMBDA
    resource_id: Mapped[str] = mapped_column(String, nullable=False)
    rule_id: Mapped[str] = mapped_column(String, nullable=False)
    title: Mapped[str] = mapped_column(String, nullable=False)
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String, nullable=False)  # CRITICAL, HIGH, MEDIUM, LOW
    framework: Mapped[str] = mapped_column(String)  # CIS, SOC2, PCI_DSS, HIPAA
    control_id: Mapped[str] = mapped_column(String)
    remediation_available: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

    scan: Mapped["SecurityScan"] = relationship("SecurityScan", back_populates="findings")
    remediation: Mapped["RemediationPlaybook"] = relationship("RemediationPlaybook", back_populates="finding", uselist=False)


class RemediationPlaybook(Base):
    __tablename__ = "remediation_playbooks"

    id: Mapped[str] = mapped_column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    finding_id: Mapped[str] = mapped_column(String, ForeignKey("security_findings.id"), unique=True)
    explanation: Mapped[str] = mapped_column(Text)
    business_impact: Mapped[str] = mapped_column(Text)
    cli_steps: Mapped[str] = mapped_column(Text)
    terraform_fix: Mapped[str] = mapped_column(Text, nullable=True)
    prevention_guidelines: Mapped[str] = mapped_column(Text)
    generated_at: Mapped[datetime] = mapped_column(DateTime, server_default=func.now())

    finding: Mapped["SecurityFinding"] = relationship("SecurityFinding", back_populates="remediation")
