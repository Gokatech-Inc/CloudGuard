from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.security import SecurityFinding, RemediationPlaybook
from app.core.config import settings


REMEDIATION_TEMPLATES = {
    "CIS-2.1.1": {
        "explanation": "Public S3 bucket access exposes your data to unauthorized internet access, potentially leading to data breaches.",
        "business_impact": "Unrestricted public access could expose sensitive customer data, IP, or PII leading to regulatory fines and reputational damage.",
        "cli_steps": "aws s3api put-public-access-block --bucket BUCKET_NAME --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
        "terraform_fix": 'resource "aws_s3_bucket_public_access_block" "example" {\n  bucket = aws_s3_bucket.example.id\n  block_public_acls = true\n  ignore_public_acls = true\n  block_public_policy = true\n  restrict_public_buckets = true\n}',
        "prevention_guidelines": "Enable S3 Block Public Access at the account level via AWS Organizations SCPs to prevent misconfiguration.",
    },
    "CIS-5.2": {
        "explanation": "Open SSH access (0.0.0.0/0) allows any internet host to attempt brute-force authentication against your EC2 instances.",
        "business_impact": "Unrestricted SSH access dramatically increases the attack surface for brute-force and credential stuffing attacks.",
        "cli_steps": "aws ec2 revoke-security-group-ingress --group-id sg-XXXXXXXX --protocol tcp --port 22 --cidr 0.0.0.0/0\naws ec2 authorize-security-group-ingress --group-id sg-XXXXXXXX --protocol tcp --port 22 --cidr YOUR_VPN_CIDR",
        "terraform_fix": 'ingress {\n  from_port = 22\n  to_port = 22\n  protocol = "tcp"\n  cidr_blocks = ["10.0.0.0/8"]  # VPN CIDR only\n}',
        "prevention_guidelines": "Use AWS Systems Manager Session Manager instead of SSH. Apply SCPs to deny 0.0.0.0/0 ingress rules.",
    },
    "CIS-1.4": {
        "explanation": "Root account access keys provide unrestricted access to all AWS resources with no ability to restrict permissions.",
        "business_impact": "Root key compromise gives an attacker complete control over your AWS account — all resources, billing, and IAM configuration.",
        "cli_steps": "aws iam delete-access-key --access-key-id ROOT_KEY_ID\nEnable MFA on root account via AWS Console > IAM > Security Credentials",
        "terraform_fix": None,
        "prevention_guidelines": "Never create root access keys. Use IAM roles with least-privilege for all automation. Enable root MFA immediately.",
    },
}

DEFAULT_REMEDIATION = {
    "explanation": "This misconfiguration violates cloud security best practices and may expose your environment to unauthorized access.",
    "business_impact": "Security misconfigurations increase risk of data breaches, compliance violations, and reputational damage.",
    "cli_steps": "Review the AWS documentation for this service and apply the recommended security configuration. Use AWS Security Hub for automated remediation guidance.",
    "terraform_fix": None,
    "prevention_guidelines": "Implement infrastructure-as-code with security-by-default configurations. Run pre-deployment security checks in CI/CD pipelines.",
}


async def _generate_ai_playbook(finding: SecurityFinding) -> dict:
    if not settings.ANTHROPIC_API_KEY:
        return REMEDIATION_TEMPLATES.get(finding.rule_id, DEFAULT_REMEDIATION)
    try:
        import anthropic
        client = anthropic.Anthropic(api_key=settings.ANTHROPIC_API_KEY)
        prompt = (
            f"You are a cloud security expert. Generate a remediation playbook for this AWS security finding:\n\n"
            f"Service: {finding.service}\nRule: {finding.rule_id}\nTitle: {finding.title}\n"
            f"Description: {finding.description}\nSeverity: {finding.severity}\n"
            f"Framework: {finding.framework}, Control: {finding.control_id}\n\n"
            f"Respond with:\n1. Plain-English explanation (2 sentences)\n"
            f"2. Business impact (1-2 sentences)\n3. CLI remediation steps\n"
            f"4. Prevention guideline (1 sentence)"
        )
        message = client.messages.create(
            model="claude-3-5-haiku-20241022",
            max_tokens=500,
            messages=[{"role": "user", "content": prompt}],
        )
        text = message.content[0].text
        template = REMEDIATION_TEMPLATES.get(finding.rule_id, DEFAULT_REMEDIATION).copy()
        template["explanation"] = text
        return template
    except Exception:
        return REMEDIATION_TEMPLATES.get(finding.rule_id, DEFAULT_REMEDIATION)


async def generate_remediation(finding_id: str, db: AsyncSession) -> RemediationPlaybook:
    result = await db.execute(select(SecurityFinding).where(SecurityFinding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise ValueError(f"Finding {finding_id} not found")

    playbook_data = await _generate_ai_playbook(finding)

    existing = await db.execute(
        select(RemediationPlaybook).where(RemediationPlaybook.finding_id == finding_id)
    )
    playbook = existing.scalar_one_or_none()

    if playbook:
        for k, v in playbook_data.items():
            setattr(playbook, k, v)
    else:
        playbook = RemediationPlaybook(finding_id=finding_id, **playbook_data)
        db.add(playbook)

    finding.remediation_available = True
    await db.commit()
    await db.refresh(playbook)
    return playbook
