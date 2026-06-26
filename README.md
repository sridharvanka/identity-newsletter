# Identity Risk Brief

A focused identity-security intelligence workbench for security engineers. It ingests high-signal vulnerability feeds, triages each item with an LLM gatekeeper, and keeps only actionable identity infrastructure risk. It also tracks proactive identity-management improvements worth evaluating.

## What it does

- Shows identity risks in a dense remediation-first table.
- Pulls CISA KEV and NVD identity-related items.
- Uses OpenAI triage to keep only CVEs, identity patches, authentication bypasses, and actionable remediation.
- Stores findings in Postgres when `DATABASE_URL` is configured.
- Falls back to local JSON files for fast local development.
- Includes an Improvements tab for deployable identity-management upgrades.

## Local development

1. Install dependencies:

```powershell
npm install
```

2. Create `.env.local` from `.env.example`.

Required for ingest:

```env
OPENAI_API_KEY=your_key_here
```

Optional:

```env
OPENAI_MODEL=gpt-4o-mini
NVD_API_KEY=
DATABASE_URL=
POSTGRES_SSL_DISABLED=false
```

3. Start the app:

```powershell
npm run dev
```

4. Open `http://localhost:3000`.

Without `DATABASE_URL`, local ingest writes to `data/vulnerabilities.json`. With `DATABASE_URL`, ingest writes to Postgres.

## Vercel deployment

Recommended production setup:

1. Push this folder as its own GitHub repository.
2. Import the GitHub repo into Vercel as a Next.js project.
3. Add environment variables in Vercel Project Settings:

```env
OPENAI_API_KEY=your_key_here
OPENAI_MODEL=gpt-4o-mini
DATABASE_URL=postgres_connection_string
NVD_API_KEY=optional_nvd_key
POSTGRES_SSL_DISABLED=false
```

4. Use Neon, Supabase, Vercel Postgres, or any managed Postgres provider for `DATABASE_URL`.
5. Deploy. The app creates the `vulnerabilities` table automatically on first read/write. The SQL is also available in `db/schema.sql` if you prefer to run it manually.

## GitHub setup

This project should be committed from the `identity-newsletter` folder, not the parent `C:\Users\sridh` Git repository.

```powershell
git init
git add .
git commit -m "Initial identity risk brief MVP"
git branch -M main
git remote add origin https://github.com/<you>/<repo>.git
git push -u origin main
```

## API routes

- `GET /api/vulnerabilities` returns sorted risk findings.
- `POST /api/ingest` fetches feeds, batches LLM triage, stores accepted findings, and returns ingest stats.

## Data model

Main production table: `vulnerabilities`

- `cve_id`
- `vendor`
- `affected_system`
- `severity_score`
- `severity_label`
- `remediation_summary`
- `source_url`
- `source_name`
- `published_at`
- `exploited_in_wild`
- `raw_summary`

## Notes

- `NVD_API_KEY` is optional, but useful for higher NVD rate limits.
- `OPENAI_API_KEY` is required only when running ingest.
- The Improvements tab currently uses curated seed data in `data/improvements.json`; it can be connected to vendor release feeds later.
