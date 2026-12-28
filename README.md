# NIDS — Web-Based Network Intrusion Detection Dashboard

A **100% browser-based** Network Intrusion Detection & SOC monitoring dashboard built with pure HTML, CSS, and vanilla JavaScript. **No Python, no backend installation, and no build step required.**

**Live links:**
- GitHub Pages: https://ashwin27-debug.github.io/NIDS-CyberSecurity/
- Vercel: https://nids-cybersecurity.vercel.app

## Features

- **100% Client-Side Web Engine:** Everything runs locally inside your browser — uploaded or pasted logs never leave your device.
- **Log Analyzer (CSV, JSON & Raw Text):** Drag & drop or paste network/firewall logs to automatically extract IPs, protocols, ports, and rule matches right in JavaScript.
- **Configurable JS Detection Rules:** Toggle 6 built-in rules (`SSH-BRUTE-007`, `OUT-ANOM-014`, `DNS-VOL-011`, `UDP-SCAN-009`, `ICMP-SWP-005`, `DHCP-NEW-002`) directly in the UI.
- **Manual Event Creator:** Log custom test events to test severity filters, charts, and alert triage workflows.
- **Interactive Traffic Analytics:** Switch between `24H`, `7D`, and `30D` views with hover crosshair tooltips and a live-computed protocol breakdown donut chart.
- **Demo Stream Simulator:** Click **Simulate feed** to preview incoming events in real time.
- **Incident Inspection Drawer:** Click any event row or alert to inspect details, copy IPs with one click, view defensive triage guidance, and mark alerts `reviewing`, `resolved`, or `open` (saved in `localStorage`).
- **Export Reports:** Download analyzed events as **CSV** or **JSON**.

## Run Locally

Just open `index.html` in any modern browser!

## Note on Browser Sandboxing

Browsers cannot perform raw OS-level packet sniffing directly for security reasons. This web app analyzes **imported/pasted network logs** and **simulated telemetry** entirely inside the browser.
