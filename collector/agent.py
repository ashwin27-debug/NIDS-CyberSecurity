"""Send a harmless connectivity test event to the NIDS backend.

This first-stage agent validates the Python -> Vercel -> Neon pipeline.
It does not capture packets or scan networks.
"""
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests
from dotenv import load_dotenv

load_dotenv(Path(__file__).with_name(".env"))

API_URL = os.getenv("NIDS_API_URL", "").strip()
API_TOKEN = os.getenv("NIDS_INGEST_TOKEN", "").strip()


def main() -> int:
    if not API_URL or "YOUR-VERCEL-DOMAIN" in API_URL:
        print("ERROR: Set NIDS_API_URL in collector/.env")
        return 1
    if not API_TOKEN or API_TOKEN.startswith("replace-"):
        print("ERROR: Set NIDS_INGEST_TOKEN in collector/.env")
        return 1

    event = {
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20",
        "protocol": "TCP",
        "event_type": "collector_connectivity_test",
        "severity": "low",
        "description": (
            "NIDS Python collector connectivity test at "
            + datetime.now(timezone.utc).isoformat()
            + ". Documentation-only test addresses; no real traffic captured."
        ),
    }

    try:
        response = requests.post(
            API_URL,
            json=event,
            headers={"x-nids-token": API_TOKEN},
            timeout=15,
        )
        if response.status_code == 201:
            result = response.json()
            print("SUCCESS: NIDS event stored in Neon PostgreSQL.")
            print(f"Event ID: {result.get('event_id')}")
            print(f"Detected at: {result.get('detected_at')}")
            return 0
        print(f"ERROR: API returned HTTP {response.status_code}")
        print(response.text[:500])
        return 1
    except requests.RequestException as exc:
        print(f"ERROR: Could not reach NIDS API: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
