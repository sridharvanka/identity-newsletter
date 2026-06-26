import { promises as fs } from "fs";
import path from "path";
import { Pool } from "pg";
import type { Improvement, Vulnerability } from "./types";

const vulnerabilityDataPath = path.join(process.cwd(), "data", "vulnerabilities.json");
const improvementDataPath = path.join(process.cwd(), "data", "improvements.json");

let pool: Pool | undefined;

function hasDatabase() {
  return Boolean(process.env.DATABASE_URL);
}

function getPool() {
  if (!process.env.DATABASE_URL) {
    throw new Error("DATABASE_URL is required for production persistence.");
  }

  pool ??= new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.POSTGRES_SSL_DISABLED === "true" ? false : { rejectUnauthorized: false }
  });

  return pool;
}

function fromDbRow(row: Record<string, unknown>): Vulnerability {
  return {
    id: String(row.id),
    cveId: String(row.cve_id ?? "CVE-PENDING"),
    vendor: String(row.vendor),
    affectedSystem: String(row.affected_system),
    severityScore: Number(row.severity_score),
    severityLabel: String(row.severity_label) as Vulnerability["severityLabel"],
    remediationSummary: String(row.remediation_summary),
    sourceUrl: String(row.source_url),
    sourceName: String(row.source_name),
    publishedAt: row.published_at ? new Date(String(row.published_at)).toISOString() : undefined,
    exploitedInWild: Boolean(row.exploited_in_wild),
    rawSummary: String(row.raw_summary ?? "")
  };
}

async function ensureJsonStore(filePath: string) {
  await fs.mkdir(path.dirname(filePath), { recursive: true });
  try {
    await fs.access(filePath);
  } catch {
    await fs.writeFile(filePath, "[]\n", "utf8");
  }
}

export async function ensureDatabaseSchema() {
  if (!hasDatabase()) return;

  await getPool().query(`
    create table if not exists vulnerabilities (
      id text primary key,
      cve_id text,
      vendor text not null,
      affected_system text not null,
      severity_score numeric(3, 1) not null default 0,
      severity_label text not null default 'unknown',
      remediation_summary text not null,
      source_url text not null,
      source_name text not null,
      published_at timestamptz,
      exploited_in_wild boolean not null default false,
      raw_summary text,
      created_at timestamptz not null default now(),
      updated_at timestamptz not null default now()
    );

    create index if not exists vulnerabilities_severity_idx
      on vulnerabilities (severity_score desc, published_at desc);

    create index if not exists vulnerabilities_cve_idx
      on vulnerabilities (cve_id);
  `);
}

export async function listVulnerabilities(): Promise<Vulnerability[]> {
  if (hasDatabase()) {
    await ensureDatabaseSchema();
    const result = await getPool().query(`
      select *
      from vulnerabilities
      order by severity_score desc, published_at desc nulls last
    `);

    return result.rows.map(fromDbRow);
  }

  await ensureJsonStore(vulnerabilityDataPath);
  const raw = await fs.readFile(vulnerabilityDataPath, "utf8");
  const rows = JSON.parse(raw) as Vulnerability[];

  return rows.sort((a, b) => {
    if (b.severityScore !== a.severityScore) {
      return b.severityScore - a.severityScore;
    }

    return new Date(b.publishedAt ?? 0).getTime() - new Date(a.publishedAt ?? 0).getTime();
  });
}

export async function listImprovements(): Promise<Improvement[]> {
  await ensureJsonStore(improvementDataPath);
  const raw = await fs.readFile(improvementDataPath, "utf8");
  const rows = JSON.parse(raw) as Improvement[];

  return rows.sort((a, b) => new Date(b.publishedAt ?? 0).getTime() - new Date(a.publishedAt ?? 0).getTime());
}

export async function upsertVulnerabilities(nextRows: Vulnerability[]) {
  if (hasDatabase()) {
    await ensureDatabaseSchema();

    for (const row of nextRows) {
      await getPool().query(
        `
          insert into vulnerabilities (
            id,
            cve_id,
            vendor,
            affected_system,
            severity_score,
            severity_label,
            remediation_summary,
            source_url,
            source_name,
            published_at,
            exploited_in_wild,
            raw_summary,
            updated_at
          ) values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, now())
          on conflict (id) do update set
            cve_id = excluded.cve_id,
            vendor = excluded.vendor,
            affected_system = excluded.affected_system,
            severity_score = excluded.severity_score,
            severity_label = excluded.severity_label,
            remediation_summary = excluded.remediation_summary,
            source_url = excluded.source_url,
            source_name = excluded.source_name,
            published_at = excluded.published_at,
            exploited_in_wild = excluded.exploited_in_wild,
            raw_summary = excluded.raw_summary,
            updated_at = now()
        `,
        [
          row.id,
          row.cveId,
          row.vendor,
          row.affectedSystem,
          row.severityScore,
          row.severityLabel,
          row.remediationSummary,
          row.sourceUrl,
          row.sourceName,
          row.publishedAt ?? null,
          row.exploitedInWild,
          row.rawSummary
        ]
      );
    }

    return listVulnerabilities();
  }

  const existing = await listVulnerabilities();
  const byId = new Map(existing.map((row) => [row.id, row]));

  for (const row of nextRows) {
    byId.set(row.id, row);
  }

  const sorted = [...byId.values()].sort((a, b) => b.severityScore - a.severityScore);
  await fs.writeFile(vulnerabilityDataPath, `${JSON.stringify(sorted, null, 2)}\n`, "utf8");

  return sorted;
}
