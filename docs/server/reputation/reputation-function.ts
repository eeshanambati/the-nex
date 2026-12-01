// sprint F16: EXAMPLE Supabase Edge Function for the Online file check (reputation lookup).
// NOT DEPLOYED. Written as a repo file for Eeshan to review; see README.md and API.md next to it.
//
// Deploy (only after review):  supabase functions deploy reputation --no-verify-jwt
// (--no-verify-jwt because the app ships no keys; the function only ever reads one table.)
//
// Privacy: this function never logs the hash, never stores it, and never stores the caller's IP.
// The hosting platform keeps its own request logs; check their retention before turning this on.

import { createClient } from "jsr:@supabase/supabase-js@2";

const HEX64 = /^[0-9a-f]{64}$/;
const MAX_BODY = 256;
const VERDICTS = new Set(["known_bad", "known_good"]);

function answer(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}

Deno.serve(async (req: Request): Promise<Response> => {
  if (req.method !== "POST") return answer({ error: "POST only" }, 405);
  const declared = Number(req.headers.get("content-length") ?? "0");
  if (!Number.isFinite(declared) || declared > MAX_BODY) return answer({ error: "too large" }, 413);

  // Read at most MAX_BODY bytes even if Content-Length was missing or wrong.
  const reader = req.body?.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (reader) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > MAX_BODY) {
      await reader.cancel();
      return answer({ error: "too large" }, 413);
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
  }

  let body: unknown;
  try {
    body = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return answer({ error: "not JSON" }, 400);
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) return answer({ error: "bad shape" }, 400);
  const keys = Object.keys(body as Record<string, unknown>);
  const raw = (body as Record<string, unknown>).sha256;
  if (keys.length !== 1 || typeof raw !== "string") return answer({ error: "bad shape" }, 400);
  const sha256 = raw.toLowerCase();
  if (!HEX64.test(sha256)) return answer({ error: "bad hash" }, 400);

  // Service role key: set by the platform as a secret, never in the repository or the app.
  const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, {
    auth: { persistSession: false },
  });
  const { data, error } = await db
    .from("reputation_hashes")
    .select("verdict")
    .eq("sha256", sha256)
    .maybeSingle();
  if (error) return answer({ error: "lookup failed" }, 503);

  const verdict = data && VERDICTS.has(data.verdict) ? data.verdict : "unknown";
  return answer({ sha256, verdict }, 200);
});
