export type FeedItem = {
  id: string;
  title: string;
  summary: string;
  sourceUrl: string;
  sourceName: string;
  publishedAt?: string;
  cveId?: string;
  exploitedInWild?: boolean;
};

export type Vulnerability = {
  id: string;
  cveId: string;
  vendor: string;
  affectedSystem: string;
  severityScore: number;
  severityLabel: "critical" | "high" | "medium" | "low" | "unknown";
  remediationSummary: string;
  sourceUrl: string;
  sourceName: string;
  publishedAt?: string;
  exploitedInWild: boolean;
  rawSummary: string;
};

export type Improvement = {
  id: string;
  category: string;
  title: string;
  vendor: string;
  whyItMatters: string;
  securityAction: string;
  maturity: "available" | "preview" | "emerging";
  sourceUrl: string;
  sourceName: string;
  publishedAt?: string;
};

export type TriageResult = Omit<Vulnerability, "id" | "sourceUrl" | "sourceName" | "publishedAt" | "exploitedInWild" | "rawSummary">;
