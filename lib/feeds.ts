import type { FeedItem } from "./types";

const nvdKeywords = [
  "okta",
  "auth0",
  "ping identity",
  "microsoft entra",
  "azure active directory",
  "keycloak",
  "saml",
  "oauth",
  "openid connect",
  "oidc",
  "fido2",
  "webauthn"
];

type CisaKevRow = {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  shortDescription: string;
  dateAdded: string;
  requiredAction: string;
  notes: string;
};

type NvdResponse = {
  vulnerabilities?: Array<{
    cve: {
      id: string;
      published: string;
      descriptions?: Array<{ lang: string; value: string }>;
      references?: { referenceData?: Array<{ url: string }> };
      metrics?: {
        cvssMetricV31?: Array<{ cvssData: { baseScore: number } }>;
        cvssMetricV30?: Array<{ cvssData: { baseScore: number } }>;
        cvssMetricV2?: Array<{ cvssData: { baseScore: number } }>;
      };
    };
  }>;
};

function recentIsoDate(daysBack: number) {
  const date = new Date();
  date.setDate(date.getDate() - daysBack);
  return date.toISOString();
}

export async function fetchCisaKev(): Promise<FeedItem[]> {
  const response = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", {
    next: { revalidate: 3600 }
  });

  if (!response.ok) {
    throw new Error(`CISA KEV fetch failed: ${response.status}`);
  }

  const payload = (await response.json()) as { vulnerabilities?: CisaKevRow[] };
  const rows = payload.vulnerabilities ?? [];

  return rows.slice(0, 150).map((row) => ({
    id: `cisa-${row.cveID}`,
    title: `${row.cveID}: ${row.vulnerabilityName}`,
    summary: `${row.shortDescription}\nRequired action: ${row.requiredAction}`,
    sourceUrl: row.notes || "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    sourceName: "CISA KEV",
    publishedAt: row.dateAdded,
    cveId: row.cveID,
    exploitedInWild: true
  }));
}

export async function fetchNvd(): Promise<FeedItem[]> {
  const headers: HeadersInit = {};
  if (process.env.NVD_API_KEY) {
    headers.apiKey = process.env.NVD_API_KEY;
  }

  const requests = nvdKeywords.map(async (keyword) => {
    const url = new URL("https://services.nvd.nist.gov/rest/json/cves/2.0");
    url.searchParams.set("keywordSearch", keyword);
    url.searchParams.set("pubStartDate", recentIsoDate(45));
    url.searchParams.set("pubEndDate", new Date().toISOString());
    url.searchParams.set("resultsPerPage", "20");

    const response = await fetch(url, { headers, next: { revalidate: 3600 } });
    if (!response.ok) {
      return [];
    }

    const payload = (await response.json()) as NvdResponse;
    return (payload.vulnerabilities ?? []).map(({ cve }) => {
      const description = cve.descriptions?.find((item) => item.lang === "en")?.value ?? "";
      const cvss =
        cve.metrics?.cvssMetricV31?.[0]?.cvssData.baseScore ??
        cve.metrics?.cvssMetricV30?.[0]?.cvssData.baseScore ??
        cve.metrics?.cvssMetricV2?.[0]?.cvssData.baseScore;

      return {
        id: `nvd-${cve.id}`,
        title: `${cve.id}: ${description.slice(0, 120)}`,
        summary: cvss ? `${description}\nNVD CVSS: ${cvss}` : description,
        sourceUrl: cve.references?.referenceData?.[0]?.url ?? `https://nvd.nist.gov/vuln/detail/${cve.id}`,
        sourceName: "NIST NVD",
        publishedAt: cve.published,
        cveId: cve.id,
        exploitedInWild: false
      } satisfies FeedItem;
    });
  });

  const nested = await Promise.all(requests);
  const byId = new Map<string, FeedItem>();
  nested.flat().forEach((item) => byId.set(item.id, item));
  return [...byId.values()];
}

export async function fetchFeedItems() {
  const settled = await Promise.allSettled([fetchCisaKev(), fetchNvd()]);
  const items = settled.flatMap((result) => (result.status === "fulfilled" ? result.value : []));
  const byId = new Map<string, FeedItem>();
  items.forEach((item) => byId.set(item.id, item));
  return [...byId.values()];
}
