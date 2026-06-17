import { NextResponse } from "next/server";
import { scanUrl } from "../../../lib/analyzer";

// node:tls is unavailable on the edge runtime, so pin this route to Node.js.
export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  let body: { url?: unknown };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid request body." }, { status: 400 });
  }

  const url = typeof body.url === "string" ? body.url.trim() : "";
  if (!url) {
    return NextResponse.json({ error: "Provide a url to scan." }, { status: 400 });
  }
  if (url.length > 2048) {
    return NextResponse.json({ error: "URL is too long." }, { status: 400 });
  }

  try {
    const result = await scanUrl(url);
    return NextResponse.json(result);
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Scan failed unexpectedly." },
      { status: 500 },
    );
  }
}
