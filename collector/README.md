# NIDS Python Collector

This first milestone checks the secure data path:

Python collector -> Vercel API -> Neon PostgreSQL.

## Setup (Windows CMD)

From the repository root:

```cmd
cd collector
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
copy .env.example .env
```

Edit `.env` and set the deployed Vercel API URL and the same ingest token configured in Vercel.

Run the connectivity test:

```cmd
python agent.py
```

The test uses documentation-only IP ranges and sends one low-severity test event. It does not capture packets or scan a network.

## Vercel environment variables

Configure these in the Vercel project settings:

- `DATABASE_URL`: Neon PostgreSQL connection string for the existing production branch.
- `NIDS_INGEST_TOKEN`: a long random secret shared only with the collector.

Never commit `.env`, database credentials, or the ingest token.
