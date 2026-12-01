# Data sources for the known-threats list

The known-threats check (technical name: known-malware list, `known_bad`) compares the SHA-256 of
files with a list of files already identified as malware. The product only accepts a list that is
signed by the publisher's key (see `docs/features/F7.md`). This page records where such a list
could come from and whether its licence allows shipping it to users.

**Current state (2026-12-01): no source is confirmed, so The Nex ships without a list.** The
known-threats check shows "Not active yet: no threat list installed" until a list is licensed,
built, signed and installed.

## Candidates checked (sprint F7, under five minutes, 2026-12-01)

| Source | What it has | Licence / terms found | Bundling in The Nex? |
|---|---|---|---|
| MalwareBazaar (abuse.ch) | SHA-256 of malware samples, daily and full exports | abuse.ch terms of use (https://abuse.ch/terms-of-use/, read 2026-12-01): CC0 is **not** stated for MalwareBazaar; commercial use may need a paid subscription (Spamhaus); copying or derivative works need express consent from abuse.ch and/or Spamhaus; access needs an abuse.ch account (Auth-Key). | **No**, not without written permission. |
| ThreatFox (abuse.ch) | indicators, some file hashes | same abuse.ch terms; not listed among the CC0 projects | **No**, same reason. |
| Feodo Tracker, SSL Blacklist, YARAify (abuse.ch) | botnet server addresses, certificate fingerprints, YARA results | the same terms page names these three as CC0 | Not a list of malware file hashes, so not used for this check. |
| VirusShare, MalShare, Hybrid Analysis, VirusTotal | hash lists / sample metadata | not checked in this sprint (time limit); each needs an account or key | Unknown: do not use until the terms are read and recorded here. |

## Rules for adding a source

1. Read and record its licence and terms here (link, date read, what they allow) before any data
   from it goes into a list.
2. A source that needs a personal key: the owner supplies the key in an environment variable at
   build time; a key is never committed. (`scripts/fetch_hash_list.py --download` stays unwired
   until a source with suitable terms exists.)
3. Build the list with `scripts/fetch_hash_list.py --from-file ...` (dedupes, sorts, checks), sign
   it with `scripts/sign_hash_list.py --sign`, and install it with `the-nex --import-list` or ship it
   with a release.
