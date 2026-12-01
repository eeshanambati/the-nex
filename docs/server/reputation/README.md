# Online file check server: README for Eeshan (sprint F16)

**Nothing here is deployed.** These are repo files for you to review. The app ships with no
reputation server, so the Settings card says "Not active yet: no reputation server set up." and its
switch cannot be turned on.

## Files

| File | What it is |
|---|---|
| `API.md` | The request and answer format, limits, and what the app does with each answer. |
| `reputation-function.ts` | Example Supabase Edge Function (Deno). Reads one table, logs nothing. |
| `schema.sql` | Example table `reputation_hashes` with row level security and no policies. |

## What you would need to decide before turning it on

1. **Where the verdicts come from.** The table is empty. `known_bad` could come from the same
   sources as the known-threats list (with their licences, see `docs/DATA_SOURCES.md`); there is no
   `known_good` source chosen yet. Until then every answer is `unknown`, which is honest but not useful.
2. **Privacy wording.** The privacy page (`ui/privacy.html`, owned by F2) must say what is sent (a
   file fingerprint only), to whom, and how long the host keeps request logs (which include IP
   addresses on most platforms). Add that before any build names a server.
3. **Rate limiting.** Supabase does not rate-limit Edge Functions per IP by default. Add a limit
   (without storing hashes) or put the function behind a proxy that has one.

## Deploying (only after review, by you)

```
psql ... -f docs/server/reputation/schema.sql            # or paste into the SQL editor
supabase functions deploy reputation --no-verify-jwt     # the app sends no key
```

## Pointing the app at it

The address is **not** a per-user setting. An administrator writes this file into the app's data
folder (the same folder as the allow list):

- Windows: `C:\ProgramData\TheNex\reputation_server.json`
- macOS: `/Library/Application Support/TheNex/reputation_server.json`

```json
{"endpoint": "https://<project>.supabase.co/functions/v1/reputation"}
```

The app accepts only `https://` addresses with a host and no `?`, `#` or `user:password@` parts, and
reads at most 4 KB of this file. After that the switch can be turned on, and only after the owner
says yes on the consent screen. A future build could ship a built-in address instead; that is a
product decision for you and is not done.

Note: in a developer run without the background service, `THENEX_DATA_DIR` can point the app at a
different data folder (unchanged existing behaviour). A server chosen that way can only ever add a
report-only note, and the owner still sees its host name on the consent screen.
