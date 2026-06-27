import { NextResponse } from "next/server";
import { fetchFeedItems } from "@/lib/feeds";
import { listVulnerabilities, upsertVulnerabilities } from "@/lib/store";
import { prioritizeTriageCandidates, triageFeedItems } from "@/lib/triage";

export const maxDuration = 300;

export async function POST() {
  try {
    const items = await fetchFeedItems();
    const candidates = prioritizeTriageCandidates(items, 60);
    const errors: string[] = [];
    let accepted = 0;
    let modelCalls = 0;

    try {
      const triage = await triageFeedItems(candidates);
      accepted = triage.vulnerabilities.length;
      modelCalls = triage.modelCalls;
      const vulnerabilities = accepted > 0 ? await upsertVulnerabilities(triage.vulnerabilities) : await listVulnerabilities();

      return NextResponse.json({
        scanned: items.length,
        candidates: candidates.length,
        modelCalls,
        accepted,
        vulnerabilities,
        errors
      });
    } catch (error) {
      errors.push(error instanceof Error ? error.message : "Unknown triage error");
      const vulnerabilities = await listVulnerabilities();

      return NextResponse.json(
        {
          scanned: items.length,
          candidates: candidates.length,
          modelCalls,
          accepted,
          vulnerabilities,
          errors
        },
        { status: errors[0]?.includes("OPENAI_API_KEY") ? 400 : 502 }
      );
    }
  } catch (error) {
    return NextResponse.json(
      {
        error: error instanceof Error ? error.message : "Ingestion failed"
      },
      { status: 500 }
    );
  }
}
