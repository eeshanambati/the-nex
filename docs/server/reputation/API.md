# Online file check: reputation server API (sprint F16)

Status: **specification only. Nothing is deployed.** The app ships with no server set up, so the
feature shows "Not active yet: no reputation server set up." and its switch cannot be turned on.

## The one request

```
POST <endpoint>            (HTTPS only; the endpoint has no ?query, no #fragment, no user:password@)
Content-Type: application/json
Accept: application/json
User-Agent: TheNex-online-file-check/1

{"sha256":"<64 lowercase hex characters>"}
```

The body is exactly one key, `sha256`. The app never sends a file name, path, contents, size,
account, device name or any identifier. Like any web request, the server can see the computer's IP
address and the time of the request. There are no cookies and no `Authorization` header (the app
ships no keys). The server must reject any other shape with `400`.

## The answer

```
200 OK
Content-Type: application/json

{"sha256":"<the same hash>","verdict":"known_bad" | "known_good" | "unknown"}
```

- `verdict` is required and must be one of the three words. Anything else is ignored by the app.
- `sha256` is optional; when present it must equal the hash that was asked about, or the app ignores
  the answer ("it was about a different file").
- The whole answer must be **4 KB or less**. Longer answers are ignored.
- No other fields are used. Do not add free text meant for the user: the app shows its own wording.

## What the app does with it

Report only. The verdict becomes one line on the file check result:

| verdict | line shown |
|---|---|
| `known_bad` | the server knows this exact file as harmful; nothing was moved or deleted; you decide |
| `known_good` | the server knows this exact file as safe; other checks still apply |
| `unknown` | the server has not seen this exact file before; normal for new or personal files |

A `known_good` answer never lowers protection: it does not allow-list the file and does not change
any other check. A `known_bad` answer never quarantines or deletes anything by itself.

## Errors and limits (client side, already built)

| Situation | What the app does |
|---|---|
| Any `3xx` redirect | Refused. The client follows **no** redirects, so it can never be sent to another host. |
| `4xx` / `5xx` | "did not get an answer"; nothing else happens. |
| Not JSON, not an object, unknown verdict, wrong echoed hash | Ignored ("could not read"). |
| Answer over 4 KB | Ignored ("far too long"). |
| Slow server | Gives up after 8 seconds in total (3 seconds to connect). |
| Plain `http://` endpoint | Refused when loading the server file and again by the HTTPS-only client. |

## Server rules (for whoever deploys it)

- Accept `POST` only, body at most 256 bytes, exactly `{"sha256": "<64 hex>"}`.
- Never store or log the hash together with the caller's IP address. Do not keep request logs longer
  than the hosting platform requires, and say so on the privacy page before turning this on.
- Rate-limit per IP (for example 60 requests per minute) without storing the hashes.
- Never answer with a redirect.
- The verdict table is filled only from sources with a stated licence and provenance (see
  `docs/DATA_SOURCES.md`); `known_good` entries need the same care as `known_bad` ones.
