import { NextResponse } from "next/server";
import { generateClientReport } from "../../../lib/ai";
import type { ScanResult } from "../../../lib/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  let scan: ScanResult;
  try {
    scan = (await request.json()) as ScanResult;
  } catch {
    return NextResponse.json({ enabled: false, error: "Invalid request body." }, { status: 400 });
  }

  if (!scan || !scan.reachable || !Array.isArray(scan.categories)) {
    return NextResponse.json({ enabled: false, error: "No scan findings to summarise." }, { status: 400 });
  }

  const report = await generateClientReport(scan);
  return NextResponse.json(report);
}
