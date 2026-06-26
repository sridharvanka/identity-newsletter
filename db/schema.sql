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
