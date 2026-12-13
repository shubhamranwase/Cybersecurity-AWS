# AWS Security Monitor
**[Live Demo](https://cybersecurity-aws.vercel.app)**

A full-stack **Cloud Security Operations (SOC) platform** designed to centralize AWS threat intelligence, security posture monitoring, audit events, and operational alerting through a unified dashboard.

Built with **React, Vite, Flask, and Boto3**, the platform integrates with AWS GuardDuty, Security Hub, CloudTrail, CloudWatch Logs, and SNS to provide threat visibility, security findings analysis, authentication auditing, log exploration, and alert escalation. It also supports a credential-free mock environment for local development, testing, and demonstrations.

---

## Table of Contents

- [Screenshots](#screenshots)
- [Architecture](#architecture)
- [Features](#features)
- [Tech Stack](#tech-stack)
- [Project Structure](#project-structure)
- [API Reference](#api-reference)
- [Getting Started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [1. Backend Setup](#1-backend-setup)
  - [2. Frontend Setup](#2-frontend-setup)
- [Configuration & Live AWS Mode](#configuration--live-aws-mode)
  - [Backend Environment Variables](#backend-environment-variables)
  - [Frontend Environment Variables](#frontend-environment-variables)
  - [Required IAM Permissions](#required-iam-permissions)
- [Testing & Verification](#testing--verification)
- [Deployment](#deployment)
- [Current Scope & Roadmap](#current-scope--roadmap)

---

## Screenshots

### Overview Console
![Overview Console](docs/screenshots/overview.png)

### GuardDuty Threat Triage
![GuardDuty Findings](docs/screenshots/guardduty.png)

### CloudWatch Logs Explorer & SNS Escalation
| CloudWatch Logs Explorer | Publish SNS Alert Modal |
| :---: | :---: |
| ![CloudWatch Logs](docs/screenshots/cloudwatch-logs.png) | ![SNS Alert Modal](docs/screenshots/sns-alert-modal.png) |

### Compact (`900×740`) & Mobile Responsive Views
| Compact Desktop (`900×740`) | Mobile (`390×844`) |
| :---: | :---: |
| ![Compact View](docs/screenshots/compact-900x740.png) | ![Mobile View](docs/screenshots/mobile.png) |

---

## Architecture

```mermaid
flowchart LR
    UI["React + Vite Console<br/>(frontend/)"] -->|"/api/* (Vite Dev Proxy / VITE_API_URL)"| API["Flask REST API<br/>(backend/app.py)"]
    API -->|"USE_REAL_AWS=false"| MOCK["Mock Service Fixtures<br/>(dummy_aws_services.py)"]
    API -->|"USE_REAL_AWS=true"| AWS["Boto3 AWS Clients<br/>(aws_services.py)"]
    AWS --> GD["AWS GuardDuty"]
    AWS --> SH["AWS Security Hub"]
    AWS --> CT["AWS CloudTrail"]
    AWS --> CW["Amazon CloudWatch Logs"]
    AWS --> SNS["Amazon SNS"]
```

---

## Features

- **SOC Console Shell**: Sticky top bar with custom geometric emblem (`BrandLogo`), `Mock Data` / `Live AWS` status indicator, and a locked, independently scrollable left navigation rail that smoothly collapses to a `64px` icon rail (with mini count badges, group divider line, and persisted `localStorage` state).
- **Executive KPI Strip**: Displays **Total Findings**, **Critical**, **High**, **Medium**, and **Low** counts (`CRITICAL >= 9`, `HIGH >= 7`, `MEDIUM >= 4`, `LOW < 4`). Clicking any KPI box jumps directly to **GuardDuty** filtered by that severity.
- **GuardDuty Threat Triage**: Two-column desktop feed with search (title, finding type, region), status filters (`All`, `Active`, `Archived`), severity filters, and one-click **Escalate** actions.
- **Severity Distribution Chart**: `ResizeObserver`-driven Recharts bar chart that scales dynamically with the panel, paired with percentage breakdowns, average severity score, and affected AWS regions.
- **Multi-Service Telemetry Views**:
  - **Security Hub Posture**: Active compliance and posture findings (`WorkflowStatus: NEW`, `RecordState: ACTIVE`).
  - **CloudTrail Console Logins**: Audit table (collapsing to stacked cards on mobile) highlighting privileged or unknown principals (`root`, `admin`, `unknown-user`) and source IPs.
  - **CloudWatch Logs Explorer**: Query log streams by log group and lookback window (`15m`, `30m`, `1h`, `6h`) with quick log-group presets.
- **SNS Alert Publishing**: Modal workflow (`POST /api/alert`) supporting custom messages or pre-filled finding escalations, automatically sanitizing subjects to AWS SNS's single-line 100-character limit.
- **Resilient Error Handling**: Uses `Promise.allSettled` so a single failing AWS service does not block healthy panels, wraps the UI in a React `ErrorBoundary`, and enforces input validation + optional `API_KEY` authentication on the backend.

---

## Tech Stack

- **Frontend**: React 19, Vite 8, Axios, Recharts 3, Lucide React, CSS custom properties (Midnight Obsidian & Cobalt theme)
- **Backend**: Python 3, Flask, Flask-CORS, Boto3, Gunicorn
- **Testing & Linting**: Python `unittest` + `unittest.mock`, ESLint 9

---

## Project Structure

```text
Cybersecurity-AWS/
├── .gitignore                          # Git ignore rules (venv, __pycache__, node_modules, dist, .env)
├── README.md
├── docs/
│   └── screenshots/                    # Documentation screenshots (PNG)
├── backend/
│   ├── .env.example                    # Sample backend environment configuration
│   ├── app.py                          # Flask app, .env loader, CORS, optional API_KEY auth, API routes
│   ├── aws_services.py                 # Live boto3 integrations (region configurable via env)
│   ├── dummy_aws_services.py           # Deterministic mock fixtures & simulated SNS publish
│   ├── render.yaml                     # Render web service configuration
│   ├── requirements.txt                # Python dependencies (flask, flask-cors, boto3, gunicorn)
│   └── test_app.py                     # Unit tests for routes, validation, auth, and AWS helpers
└── frontend/
    ├── .env.production                 # Production API base URL (VITE_API_URL)
    ├── eslint.config.js                # ESLint configuration
    ├── index.html                      # HTML entry point
    ├── package.json                    # Dependencies and npm scripts
    ├── vite.config.js                  # Vite dev proxy (/api -> 127.0.0.1:5000) and build config
    ├── public/
    │   └── favicon.svg                 # Custom SVG favicon matching BrandLogo
    └── src/
        ├── App.jsx                     # Root component with React ErrorBoundary
        ├── main.jsx                    # React DOM entry point
        ├── index.css                   # Console layout, theme tokens, animations, responsive rules
        ├── Dashboard.jsx               # Main SOC shell, polling, KPI strip, and service views
        ├── utils/
        │   └── severity.js             # Shared severity mapping, colors, and timestamp formatting
        └── Components/
            ├── AlertCard.jsx           # GuardDuty finding card with SNS escalation trigger
            ├── AlertModal.jsx          # Accessible modal dialog for publishing SNS alerts
            ├── BrandLogo.jsx           # Custom geometric vector logo
            ├── CloudWatchLogsPanel.jsx # CloudWatch Logs query form and stream viewer
            ├── LogTable.jsx            # Responsive CloudTrail ConsoleLogin table/cards
            ├── SecurityHubPanel.jsx    # Security Hub findings list
            └── ThreatChart.jsx         # ResizeObserver-backed Recharts severity bar chart
```

---

## API Reference

Local base URL: `http://localhost:5000` (proxied at `/api` by Vite in development).

| Method | Endpoint | Parameters / Body | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | - | Service summary (`service`, `status`, `mode`, available `endpoints`). |
| `GET` | `/api/health` | - | Health check returning `{"status": "ok", "mode": "mock" \| "aws", "auth_enabled": bool}`. |
| `GET` | `/api/guardduty` | - | Returns GuardDuty `findings` and `count` (live mode fetches up to 20 findings with severity `>= 4`). |
| `GET` | `/api/cloudtrail` | - | Returns recent CloudTrail `ConsoleLogin` `events` with ISO 8601 timestamps. |
| `GET` | `/api/logs` | `group` (default `/aws/cloudtrail`), `minutes` (`1`–`43200`, default `30`) | Returns up to 50 CloudWatch log events; returns `400` if `minutes` is invalid or out of range. |
| `GET` | `/api/securityhub` | - | Returns up to 20 `NEW` and `ACTIVE` Security Hub `findings` and `count`. |
| `POST` | `/api/alert` | JSON: `{"subject": "...", "message": "..."}` | Publishes an SNS notification to `SNS_TOPIC_ARN`; sanitizes `subject` to 100 single-line chars and requires `message`. |

> **Authentication**: When `API_KEY` is configured on the backend, all `/api/*` endpoints except `/api/health` require either an `X-API-Key: <key>` or `Authorization: Bearer <key>` header (returning `401 Unauthorized` otherwise). Unknown routes return JSON `404`.

---

## Getting Started

### Prerequisites

- **Python 3.9+** and `pip`
- **Node.js 18+** and `npm`
- *(Optional)* An AWS account with configured credentials if running with `USE_REAL_AWS=true`

### 1. Backend Setup

```bash
cd backend

# Create and activate a virtual environment
python -m venv venv

# Windows (PowerShell)
.\venv\Scripts\Activate.ps1
# macOS / Linux
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# (Optional) Copy sample environment file to customize configuration
cp .env.example .env

# Start the Flask API server (default: http://127.0.0.1:5000)
python app.py
```

By default, `USE_REAL_AWS` is `false`, so the backend automatically serves mock fixtures from `backend/dummy_aws_services.py`.

### 2. Frontend Setup

Open a second terminal:

```bash
cd frontend

# Install dependencies
npm install

# Start the Vite development server (http://localhost:5173)
npm run dev
```

In development, `Dashboard.jsx` defaults to `/api`, which `vite.config.js` proxies directly to `http://127.0.0.1:5000` (avoiding CORS and IPv4/IPv6 `localhost` mismatches regardless of which port Vite chooses).

---

## Configuration & Live AWS Mode

`backend/app.py` automatically loads `backend/.env` at startup (without overriding existing shell environment variables). See [`backend/.env.example`](backend/.env.example).

### Backend Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `USE_REAL_AWS` | `false` | Set to `true` to query live AWS services via `boto3`. |
| `AWS_DEFAULT_REGION` | `us-east-1` | AWS region used by `boto3` clients (`AWS_REGION` also supported). |
| `SNS_TOPIC_ARN` | `""` | Target SNS Topic ARN (required when `USE_REAL_AWS=true` and calling `POST /api/alert`). |
| `CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173,https://cybersecurity-aws.vercel.app` | Comma-separated list of allowed frontend origins. |
| `API_KEY` | `""` | Optional shared API key (`X-API-Key` or `Authorization: Bearer`) to protect `/api/*`. |
| `FLASK_DEBUG` | `false` | Enables Flask debug reloader when running `python app.py`. |
| `PORT` | `5000` | Server port when running `python app.py`. |

### Frontend Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `VITE_API_URL` | `/api` (dev) / `https://cybersecurity-aws.onrender.com/api` (prod) | Base URL for backend API requests. |
| `VITE_API_KEY` | `""` | Optional API key sent in `X-API-Key` header when backend `API_KEY` is enabled. |

### Required IAM Permissions

When `USE_REAL_AWS=true`, configure standard AWS credentials (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `~/.aws/credentials`, or an IAM role) with:
- **GuardDuty**: `guardduty:ListDetectors`, `guardduty:ListFindings`, `guardduty:GetFindings`
- **CloudTrail**: `cloudtrail:LookupEvents`
- **CloudWatch Logs**: `logs:FilterLogEvents`
- **Security Hub**: `securityhub:GetFindings`
- **SNS**: `sns:Publish`

---

## Testing & Verification

### Backend Unit Tests

From `backend/`:

```bash
python -m unittest discover -v
```

Covers all API endpoints, `/api/logs` range validation, `/api/alert` JSON validation and SNS subject sanitization, optional `API_KEY` auth, JSON `404` responses, and `aws_services.py` edge cases via mocked `boto3` clients.

### Frontend Lint & Production Build

From `frontend/`:

```bash
npm run lint     # Run ESLint across src/
npm run build    # Build production bundle into dist/
npm run preview  # Preview the production build locally
```

---

## Deployment

- **Backend (Render)**: Configured via [`backend/render.yaml`](backend/render.yaml) (`pip install -r requirements.txt` and `gunicorn app:app`). Note: Because `render.yaml` is inside `backend/`, set the service **Root Directory** to `backend` in Render (or move `render.yaml` to the repository root for Blueprint deploys), and configure `USE_REAL_AWS`, `SNS_TOPIC_ARN`, `API_KEY`, and AWS credentials in the Render dashboard.
- **Frontend (Vercel)**: Uses [`frontend/.env.production`](frontend/.env.production) (`VITE_API_URL=https://cybersecurity-aws.onrender.com/api`) and builds static output to `frontend/dist`.

---

## Current Scope & Roadmap

- Live AWS queries currently target a single region (`AWS_DEFAULT_REGION`) and `detectors[0]` in GuardDuty, capped at 20 findings / 50 log events without pagination.
- CloudTrail lookups filter specifically for `ConsoleLogin` events; expanding to IAM, S3, and trail-tampering events is a natural next step.
- Findings are read-only in the UI (aside from SNS escalation); adding GuardDuty/Security Hub status updates (`Archive` / `Resolve`) and EventBridge-driven automated alerting would extend operational workflows.
