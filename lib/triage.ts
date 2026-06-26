import type { FeedItem, TriageResult, Vulnerability } from "./types";

const identityTerms = [
  "identity",
  "saml",
  "oauth",
  "oidc",
  "openid",
  "fido",
  "webauthn",
  "mfa",
  "sso",
  "authentication",
  "authorization",
  "token",
  "session",
  "okta",
  "auth0",
  "ping",
  "entra",
  "azure active directory",
  "keycloak"
];

const batchSize = 10;

type BatchTriageRow = TriageResult & {
  feedId: string;
};

function severityLabel(score: number): TriageResult["severityLabel"] {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  if (score > 0) return "low";
  return "unknown";
}

function normalizeResult(value: unknown): BatchTriageRow | null {
  if (!value || typeof value !== "object") return null;
  const row = value as Partial<BatchTriageRow>;
  const severityScore = Number(row.severityScore);

  if (!row.feedId || !row.vendor || !row.affectedSystem || !row.remediationSummary || Number.isNaN(severityScore)) {
    return null;
  }

  return {
    feedId: String(row.feedId),
    cveId: row.cveId || "CVE-PENDING",
    vendor: String(row.vendor),
    affectedSystem: String(row.affectedSystem),
    severityScore: Math.max(0, Math.min(10, severityScore)),
    severityLabel: row.severityLabel ?? severityLabel(severityScore),
    remediationSummary: String(row.remediationSummary)
  };
}

function toVulnerability(item: FeedItem, triage: TriageResult): Vulnerability {
  return {
    id: `${triage.cveId}-${triage.vendor}-${triage.affectedSystem}`.toLowerCase().replace(/[^a-z0-9]+/g, "-"),
    ...triage,
    sourceUrl: item.sourceUrl,
    sourceName: item.sourceName,
    publishedAt: item.publishedAt,
    exploitedInWild: Boolean(item.exploitedInWild),
    rawSummary: item.summary
  };
}

function extractOutputText(payload: { output_text?: string; output?: Array<{ content?: Array<{ text?: string }> }> }) {
  return (
    payload.output_text ??
    payload.output?.flatMap((item) => item.content ?? []).find((content) => content.text)?.text ??
    "[]"
  );
}

export function cheapIdentityPrecheck(item: FeedItem) {
  const haystack = `${item.title} ${item.summary}`.toLowerCase();
  return identityTerms.some((term) => haystack.includes(term));
}

export function prioritizeTriageCandidates(items: FeedItem[], limit = 60) {
  return items
    .filter((item) => item.sourceName === "CISA KEV" || cheapIdentityPrecheck(item))
    .sort((a, b) => {
      if (a.exploitedInWild !== b.exploitedInWild) return a.exploitedInWild ? -1 : 1;
      return new Date(b.publishedAt ?? 0).getTime() - new Date(a.publishedAt ?? 0).getTime();
    })
    .slice(0, limit);
}

export async function triageFeedItems(items: FeedItem[]): Promise<{ vulnerabilities: Vulnerability[]; modelCalls: number }> {
  if (!process.env.OPENAI_API_KEY) {
    throw new Error("OPENAI_API_KEY is required for LLM triage.");
  }

  const vulnerabilities: Vulnerability[] = [];
  let modelCalls = 0;

  for (let index = 0; index < items.length; index += batchSize) {
    const batch = items.slice(index, index + batchSize);
    modelCalls += 1;

    const response = await fetch("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${process.env.OPENAI_API_KEY}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        model: process.env.OPENAI_MODEL || "gpt-4o-mini",
        input: [
          {
            role: "system",
            content:
              "You are the gatekeeper for an identity-security newsletter aimed at security engineers. Analyze each item independently. Keep an item only if it contains a CVE, a patch for an identity system, or an authentication bypass technique targeting SAML, OAuth, OIDC, FIDO2, WebAuthn, MFA, SSO, tokens, identity providers, or access-management infrastructure. Return only valid JSON shaped as {\"results\":[...]}. Exclude irrelevant items. Each result must include feedId, cveId, vendor, affectedSystem, severityScore, severityLabel, and remediationSummary. The remediationSummary must be a direct action for a security engineer."
          },
          {
            role: "user",
            content: JSON.stringify(
              batch.map((item) => ({
                feedId: item.id,
                title: item.title,
                summary: item.summary,
                source: item.sourceName,
                cveId: item.cveId,
                sourceUrl: item.sourceUrl,
                publishedAt: item.publishedAt,
                exploitedInWild: item.exploitedInWild
              }))
            )
          }
        ],
        text: {
          format: {
            type: "json_object"
          }
        }
      })
    });

    if (!response.ok) {
      const message = await response.text();
      throw new Error(`OpenAI triage failed: ${response.status} ${message.slice(0, 240)}`);
    }

    const payload = (await response.json()) as { output_text?: string; output?: Array<{ content?: Array<{ text?: string }> }> };
    const parsed = JSON.parse(extractOutputText(payload)) as { results?: unknown[] } | unknown[] | null;
    const results = Array.isArray(parsed) ? parsed : parsed?.results ?? [];

    for (const rawResult of results) {
      const triage = normalizeResult(rawResult);
      if (!triage) continue;

      const item = batch.find((candidate) => candidate.id === triage.feedId);
      if (item) {
        const row = {
          cveId: triage.cveId,
          vendor: triage.vendor,
          affectedSystem: triage.affectedSystem,
          severityScore: triage.severityScore,
          severityLabel: triage.severityLabel,
          remediationSummary: triage.remediationSummary
        };
        vulnerabilities.push(toVulnerability(item, row));
      }
    }
  }

  return { vulnerabilities, modelCalls };
}

