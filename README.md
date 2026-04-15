# SentinelScan

Internal Dynamic Application Security Testing (DAST) platform powered by OWASP ZAP.

SentinelScan provides a web-based interface for managing security scans, viewing results, and generating professional PDF reports — all running in Docker containers.

## Features

- **Project Management** — Organize targets into projects
- **Multiple Scan Types** — Baseline (passive), Full (active + passive), API (OpenAPI/Swagger)
- **Authentication Support** — None, Basic Auth, Bearer Token, Form-Based
- **Real-time Progress** — Live scan progress tracking in the browser
- **PDF Reports** — Executive Summary and Detailed Findings reports with company branding
- **Analytics** — Vulnerability trends, risk distribution, top vulnerabilities
- **Configurable** — Company name, logo, report text, ZAP settings — all from the UI

## Prerequisites

- Docker Engine 20.10+
- Docker Compose V2

## Quick Start

```bash
# Clone and enter the directory
cd sentinelscan

# Copy and edit environment variables
cp .env.example .env
# Edit .env with your preferred settings

# Start everything
docker compose up -d

# Open in browser
open http://localhost:5000
```

Default credentials: `admin` / `changeme123`

ZAP takes ~30 seconds to fully start. The web app waits for ZAP to be healthy before starting.

## Configuration

### Environment Variables

| Variable             | Default                       | Description               |
| -------------------- | ----------------------------- | ------------------------- |
| `APP_NAME`           | SentinelScan                  | Tool name displayed in UI |
| `APP_LOGIN_USERNAME` | admin                         | Login username            |
| `APP_LOGIN_PASSWORD` | changeme123                   | Login password            |
| `ZAP_API_KEY`        | supersecretapikey123          | ZAP API key               |
| `COMPANY_NAME`       | Acme Corporation              | Company name for reports  |
| `TEAM_NAME`          | DevSecOps Team                | Team name for reports     |
| `APPROVED_BY`        | John Smith - Head of Security | Report approver           |
| `SECRET_KEY`         | (random)                      | Session secret key        |

### Company Logo

Place your company logo as `logos/logo.png` (or `.jpg`). It will appear on PDF report headers. You can also upload it via Settings in the web UI.

### Settings

All settings can be modified in the Settings page after login, including:

- Branding (company name, tool name, team name)
- Report text (disclaimer, footer)
- ZAP configuration (API URL, key, scan policy)
- General (items per page, session timeout)

## Architecture

```
sentinelscan/
├── docker-compose.yml    # ZAP + Web app services
├── web/                  # Flask application
│   ├── app.py            # Routes and main app
│   ├── config.py         # Configuration from env vars
│   ├── database.py       # SQLite models and queries
│   ├── zap_client.py     # ZAP REST API client
│   ├── scanner.py        # Scan orchestration (async)
│   ├── report_generator.py # PDF report generation
│   └── templates/        # Jinja2 HTML templates
├── data/                 # SQLite database (persistent)
├── logos/                # Company logo (persistent)
└── reports/              # Generated PDFs (persistent)
```

## Stopping

```bash
docker compose down
```

Data persists in the `data/`, `logos/`, and `reports/` directories.

## Security Notice

This tool is designed for **internal use only** on systems you are authorized to test. Automated scanning without authorization is illegal in most jurisdictions.
