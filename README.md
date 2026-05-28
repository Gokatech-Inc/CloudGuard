# CloudGuard — Cloud Security Posture & Compliance Automation Platform

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/FastAPI-0.115-009688?style=flat-square&logo=fastapi&logoColor=white" />
  <img src="https://img.shields.io/badge/AWS_Bedrock-FF9900?style=flat-square&logo=amazonaws&logoColor=white" />
  <img src="https://img.shields.io/badge/Boto3-AWS_SDK-FF9900?style=flat-square&logo=amazonaws&logoColor=white" />
  <img src="https://img.shields.io/badge/Claude_AI-Anthropic-8B5CF6?style=flat-square" />
  <img src="https://img.shields.io/badge/PostgreSQL-15-336791?style=flat-square&logo=postgresql&logoColor=white" />
  <img src="https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker&logoColor=white" />
  <img src="https://img.shields.io/badge/License-MIT-22C55E?style=flat-square" />
</p>

> **Enterprise Cloud Security Posture & Compliance Automation Platform** — continuous AWS/Azure/GCP misconfiguration scanning, CIS Benchmark and SOC 2 compliance checks, AI-generated remediation playbooks via AWS Bedrock + Claude, and real-time security posture scoring.

---

## Overview

CloudGuard continuously scans cloud infrastructure configurations against security best practices and compliance frameworks (CIS Benchmarks, SOC 2, PCI DSS, HIPAA). Every misconfiguration is scored by severity and mapped to the relevant control. Claude AI — accessed via AWS Bedrock — generates step-by-step remediation playbooks tailored to the specific resource, account, and environment. Security teams get a unified posture score and trending risk dashboard across all their cloud accounts.

Designed for **DevSecOps teams, cloud security architects, and compliance officers** managing multi-account cloud environments.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                      CloudGuard Platform                         │
│                                                                  │
│  ┌──────────┐  ┌──────────────┐  ┌────────────┐  ┌──────────┐  │
│  │  Scans   │  │  Compliance  │  │Remediation │  │  Auth    │  │
│  │   API    │  │     API      │  │    API     │  │  API     │  │
│  └────┬─────┘  └──────┬───────┘  └──────┬─────┘  └──────────┘  │
│       │               │                 │                       │
│  ┌────▼───────────────▼─────────────────▼──────────────────┐   │
│  │                  Service Layer                           │   │
│  │  ┌───────────────────────┐  ┌────────────────────────┐  │   │
│  │  │  Cloud Scanner        │  │  AI Remediation Engine │  │   │
│  │  │  Boto3 / Cloud APIs   │  │  AWS Bedrock + Claude  │  │   │
│  │  │  CIS · SOC2 · PCI     │  │  Step-by-step playbook │  │   │
│  │  └───────────────────────┘  └────────────────────────┘  │   │
│  └──────────────────────────────────────────────────────────┘   │
│                         │                                       │
│  ┌──────────────────────▼──────────────────────────────────┐   │
│  │        AWS APIs  ·  PostgreSQL 15  ·  Redis Cache       │   │
│  │    findings · compliance_checks · accounts · remediation │   │
│  └─────────────────────────────────────────────────────────┘   │
└──────────────────────────────────────────────────────────────────┘
```

---

## Features

### 1. Multi-Cloud Configuration Scanning
Scan AWS, Azure, and GCP resources for misconfigurations. Supported services: S3 (bucket policies, public access), EC2 (security groups, unencrypted volumes), IAM (over-privileged roles, MFA gaps), RDS (encryption, public accessibility), Lambda (function URLs, permissions).

### 2. Compliance Framework Mapping
Map every finding to CIS Benchmark controls, SOC 2 Trust Service Criteria, PCI DSS requirements, and HIPAA safeguards. Generate compliance gap reports by framework and control domain.

### 3. AI-Powered Remediation Playbooks
Each finding triggers a remediation request to AWS Bedrock (Claude). The AI generates: plain-English explanation, business impact, step-by-step CLI/console remediation steps, infrastructure-as-code fix (Terraform), and prevention guidelines.

### 4. Posture Scoring
Real-time Security Posture Score (0–100) computed from: critical findings count, high findings count, compliance gap percentage, and remediation velocity. Score trends show whether posture is improving or degrading week-over-week.

### 5. Continuous Monitoring & Alerting
Schedule scans on configurable intervals. Alert on new CRITICAL findings via webhook, email, or Slack integration. Track Mean Time to Remediate (MTTR) per severity level.

---

## API Endpoints

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| POST | `/api/v1/auth/register` | Public | Register user |
| POST | `/api/v1/auth/login` | Public | Login |
| POST | `/api/v1/accounts` | Admin | Register cloud account |
| POST | `/api/v1/scans/{account_id}` | Required | Trigger security scan |
| GET | `/api/v1/scans/{account_id}` | Required | Get latest scan results |
| GET | `/api/v1/scans/{account_id}/findings` | Required | List findings by severity |
| POST | `/api/v1/remediation/{finding_id}` | Required | Generate AI remediation |
| GET | `/api/v1/compliance/{account_id}` | Required | Get compliance report |
| GET | `/api/v1/posture/{account_id}` | Required | Get posture score + trend |
| GET | `/health` | Public | Health check |

---

## Getting Started

```bash
git clone https://github.com/Gokatech-Inc/CloudGuard.git
cd CloudGuard && cp .env.example .env
# Set AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, ANTHROPIC_API_KEY
docker-compose up -d
# API: http://localhost:8000 · Docs: http://localhost:8000/docs
```

---

## License

MIT License — **Gokatech Inc** · Cloud Security
