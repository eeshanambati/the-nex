// sprint F2: account deletion request. Example Supabase Edge Function, kept in the repository for review.
// NOT DEPLOYED. Deploy steps and checks: docs/server/account-deletion/README.md.
//
// Called by the desktop app (ui/auth.js requestDeletion) as
//   POST <project>/functions/v1/request-account-deletion   Authorization: Bearer <the user's access token>
//   body: {"confirm": true}
// It deletes only the caller's own account: the user comes from the caller's token, never from the body.
// Reply: {"status":"deleted"} when done; errors as {"error": "..."} with an HTTP status.
import { createClient } from "npm:@supabase/supabase-js@2";

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") return json({ error: "Use POST." }, 405);

  const url = Deno.env.get("SUPABASE_URL") ?? "";
  const anon = Deno.env.get("SUPABASE_ANON_KEY") ?? "";
  const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? ""; // set by Supabase for functions; never in the app
  if (!url || !anon || !service) return json({ error: "Server not configured." }, 500);

  const authHeader = req.headers.get("Authorization") ?? "";
  if (!/^Bearer\s+\S+$/.test(authHeader)) return json({ error: "Sign in first." }, 401);

  let body: { confirm?: unknown } = {};
  try { body = await req.json(); } catch { /* empty or not JSON */ }
  if (body.confirm !== true) return json({ error: "Confirmation missing." }, 400);

  // Who is asking: taken from the caller's own token.
  const asUser = createClient(url, anon, { global: { headers: { Authorization: authHeader } }, auth: { persistSession: false } });
  const { data: who, error: whoErr } = await asUser.auth.getUser();
  const user = who?.user;
  if (whoErr || !user) return json({ error: "Sign in again first." }, 401);

  const admin = createClient(url, service, { auth: { persistSession: false } });

  // 1. A record that the request happened (user id and time only, no email), for the operator's audit.
  const { data: reqRow, error: logErr } = await admin
    .from("account_deletion_requests")
    .insert({ user_id: user.id })
    .select("id")
    .single();
  if (logErr) return json({ error: "Could not record the request." }, 500);

  // 2. The user's synced computers and their commands, as the user (row-level security limits this to
  //    their own rows). If the tables reference auth.users with ON DELETE CASCADE, step 3 also covers them.
  await asUser.from("device_commands").delete().not("id", "is", null);
  await asUser.from("devices").delete().not("id", "is", null);

  // 3. The account itself (email, password hash, sessions).
  const { error: delErr } = await admin.auth.admin.deleteUser(user.id);
  if (delErr) return json({ error: "The account could not be deleted. The request was recorded." }, 500);

  await admin.from("account_deletion_requests").update({ completed_at: new Date().toISOString() }).eq("id", reqRow.id);
  return json({ status: "deleted" });
});
