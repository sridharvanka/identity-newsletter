import { NextResponse } from "next/server";
import { listVulnerabilities } from "@/lib/store";

export async function GET() {
  const rows = await listVulnerabilities();
  return NextResponse.json({ vulnerabilities: rows });
}
