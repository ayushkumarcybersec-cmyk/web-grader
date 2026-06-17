import Anthropic from "@anthropic-ai/sdk";
import type { ClientReport, ScanResult } from "./types";

// Sonnet gives the best balance of quality and cost for this explanation task.
// Swap to "claude-haiku-4-5-20251001" to cut cost, or "claude-opus-4-8" for max depth.
const MODEL = "claude-sonnet-4-6";

const SYSTEM_PROMPT = `You are a security analyst writing a short internal remediation report for the team that owns the scanned website. The reader is technical but not necessarily a security specialist.

Rules:
- Use only the findings provided. Do not invent issues, CVEs, or facts not present in the data.
- Frame everything in terms of business and user risk, in plain language. No jargon dumps.
- Be concise and direct. Sentence case. No marketing language, no filler, no apologies.
- Prioritise by real-world impact: failed checks generally matter more than warnings.
- Respond with ONLY valid JSON (no markdown, no code fences, no preamble) matching this shape:
{
  "executiveSummary": "2-3 sentences a non-technical stakeholder can act on.",
  "priorities": [
    { "title": "short imperative", "severity": "critical|high|medium|low", "why": "the risk in one sentence", "fix": "the concrete remediation in one sentence" }
  ]
}
Include at most 6 priorities, most important first. If posture is strong, say so and keep priorities short.`;

/** Compact the scan into just what the model needs, to keep tokens low. */
function summariseForModel(scan: ScanResult) {
  return {
    url: scan.finalUrl,
    grade: scan.grade,
    score: scan.score,
    findings: scan.categories.flatMap((cat) =>
      cat.checks
        .filter((c) => c.status === "fail" || c.status === "warn")
        .map((c) => ({ category: cat.title, check: c.name, status: c.status, detail: c.detail })),
    ),
  };
}

export async function generateClientReport(scan: ScanResult): Promise<ClientReport> {
  if (!process.env.ANTHROPIC_API_KEY) {
    return { enabled: false };
  }

  const client = new Anthropic(); // reads ANTHROPIC_API_KEY from the environment

  try {
    const message = await client.messages.create({
      model: MODEL,
      max_tokens: 1200,
      system: SYSTEM_PROMPT,
      messages: [
        {
          role: "user",
          content: `Scan findings:\n${JSON.stringify(summariseForModel(scan), null, 2)}`,
        },
      ],
    });

    const text = message.content
      .filter((block): block is Anthropic.TextBlock => block.type === "text")
      .map((block) => block.text)
      .join("")
      .trim();

    const cleaned = text.replace(/^```(?:json)?/i, "").replace(/```$/i, "").trim();
    const parsed = JSON.parse(cleaned) as Omit<ClientReport, "enabled">;

    return {
      enabled: true,
      executiveSummary: parsed.executiveSummary,
      priorities: Array.isArray(parsed.priorities) ? parsed.priorities : [],
    };
  } catch (err) {
    return {
      enabled: true,
      error: err instanceof Error ? err.message : "Failed to generate the internal report.",
    };
  }
}
