# NIDS — Network Intrusion Detection System

A responsive security monitoring dashboard built with HTML, CSS and vanilla JavaScript. The current dashboard uses clearly labelled sample telemetry so the interface can be reviewed before a sensor is connected.

## Dashboard features

- Security-event overview and severity indicators
- Traffic-volume chart and protocol breakdown
- Searchable and severity-filtered event table
- Recent alert panel and sensor connection status
- CSV export of the displayed event dataset
- Responsive desktop and mobile navigation

## Run locally

No build tools are required.

1. Clone this repository.
2. Open `index.html` in a browser, or serve the folder with a local static web server.
3. The dashboard starts in **DEMO MODE** and displays sample events.

## Current integration status

The dashboard UI is implemented, but live monitoring is **not connected yet**. The event rows, chart and alerts are sample data. Do not treat them as observations from a real network.

The Neon PostgreSQL database has the initial `public.security_events` and `public.alerts` tables. The next implementation stage is a secure API layer that reads those tables and a Python collector that submits defensive event metadata from a network you own or are explicitly authorized to monitor.

## Planned architecture

```text
Authorized lab network
        |
Python collector + detection rules
        |
Authenticated API (server-side secrets only)
        |
Neon PostgreSQL
        |
Dashboard API / Vercel
        |
NIDS browser dashboard
```

Vercel is suitable for hosting the static dashboard and request-based API routes. It is not a continuously running raw-packet capture host. Run the Python collector separately on an always-on authorized lab machine or server.

## Security notes

- Never place the Neon connection string or database password in browser JavaScript.
- Keep secrets in local environment variables and Vercel project environment variables.
- Do not commit `.env` files or credentials.
- Restrict collector access to networks and systems you are authorized to monitor.
- Use HTTPS and authenticate collector-to-API requests before enabling live ingestion.

## Deployment

Import this repository into Vercel. The project can be deployed as a static site from the repository root; no build command is required and the output directory is `.`.

## Project status

- [x] Initial dashboard UI
- [x] Sample event table, filters and CSV export
- [x] Neon database tables created
- [ ] Authenticated API integration
- [ ] Python collector integration
- [ ] Live database-backed charts and alerts
