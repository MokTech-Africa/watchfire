# Building a verification backup server

This is the specification a backup server is built from. It is enough to
build one in any language without reading Certigniter's code. Our own server,
Watchfire (`watchfire/`), follows it, and the conformance checker tests any server
against it.

A backup server keeps a signed copy of what an Enterprise organization's
certificates need in order to be checked. If Certigniter is down, the
organization points its verification domain at the backup server. Every
certificate that prints that domain then still opens and verifies, and any
copy of its PDF can still be checked.

The routes are documented in Certigniter's API reference.

- [What you need](#what-you-need)
- [Signed records](#signed-records)
- [Record kinds and their fields](#record-kinds-and-their-fields)
- [The change log](#the-change-log)
- [Following the feed](#following-the-feed)
- [Full exports](#full-exports)
- [Checking a file against the XRP Ledger](#checking-a-file-against-the-xrp-ledger)
- [Versioning](#versioning)
- [What a server must answer](#what-a-server-must-answer)
- [What we recommend a server does](#what-we-recommend-a-server-does)
- [The conformance checker](#the-conformance-checker)
- [What can't happen while Certigniter is down](#what-cant-happen-while-certigniter-is-down)

## What you need

- **An Enterprise organization, or its sandbox.** The sandbox exports and
  feeds exactly as live does, so build against it first.
- **An API key with only the `backups` scope.** An Owner or Admin makes it
  under Settings > API keys. Send it as `Authorization: Bearer <key>`.
- **A backup.** Your server makes one on first use:
  `POST /api/v1/backups {"name": "Registrar's server"}` answers 201 with
  its `id`. Its `status` is `building` while Certigniter signs the records
  of what was issued before. Exports and the feed answer 409 until it is
  `ready`.

Every route is under `https://<certigniter>/api/v1`. Errors are RFC 9457
problem details. Writes take an `Idempotency-Key` header.

## Signed records

Everything you store is a record: a compact JWS (RFC 7515) signed with an
export key.

- **Header:** `{"alg": "EdDSA", "typ": "certigniter-export+jws", "kid": "<key id>"}`.
  Refuse any other `alg` or `typ`.
- **Signature:** Ed25519 over the JWS signing input (`header.payload`, both
  base64url without padding).
- **Payload:** a JSON object. It always has `format` (an integer, `1` today),
  `kind`, `subject` and `version`.
- **Hash:** a record's hash is the SHA-256 of its compact text exactly as
  received (after trimming whitespace), as lowercase hex. The log names
  records by this hash.

### The export keys

The public keys are published as a JWKS at
`https://<certigniter>/.well-known/certigniter-export-keys`. Each key is an
Ed25519 JWK (`kty: OKP`, `crv: Ed25519`, `x`) with its `kid`.

- **First sync:** fetch the JWKS over HTTPS from the address you were
  configured with, and trust those keys from then on.
- **After that:** accept a new key only from a `key` record in the log or an
  export, signed by a key you already trust. Never fetch the JWKS again to
  learn a key. A swapped key file then can't make you accept a forgery, and
  you never need the JWKS while Certigniter is down.

## Record kinds and their fields

A field that would be `null` is left out. New fields may appear in any
record: keep every record whole, even the parts you don't use.

### `certificate`

`subject` is the certificate's public id. `status` is `issued`, `revoked`,
`erased` or `deleted`.

- **Erased and deleted** certificates are markers. They hold `format`,
  `kind`, `subject`, `version` and `status`, and no personal data.
- **Issued and revoked** certificates are live. They hold what the
  certificate's page shows:

| Field | What it says |
| --- | --- |
| `serial` | the serial printed on it |
| `name` | the recipient's name, as the page shows it |
| `program` | the program's name |
| `issued_at`, `expires_at`, `revoked_at`, `corrected_at` | ISO 8601 in UTC |
| `revocation_reason` | the public note the issuer chose to show |
| `replaced` | `true` when it was revoked because another took its place |
| `replaces`, `renews`, `replaced_by`, `renewed_by` | public ids of related certificates |
| `file` | `{"sha256", "renderer"}`: the PDF's SHA-256 (never the PDF) |
| `anchor` | `{"root", "proof", "algorithm", "transaction", "ledger_index", "network", "account", "closed_at"}`, once the file is anchored on the XRP Ledger |
| `credential` | the Open Badge as a VC-JWT, when the program awards one |
| `credential_document` | the same credential as JSON with an `eddsa-rdfc-2022` Data Integrity proof |

Expiry is never a status. Compare `expires_at` with your own clock.

### `document`

A file verifiers fetch, which you must serve byte for byte (see
[exact bytes](#exact-bytes)). `subject` is its path, such as
`/issuers/01J…/did.json`, `/dids/did:web:…`, `/.well-known/did.json`, a
status list, an achievement or its image. Fields:

- `content_type`;
- `body`;
- `encoding`: `"base64"` when `body` is binary (an image), absent when
  `body` is the text itself.

The subject is the path decoded once. Decode a request's path the same way
before you look it up.

### `organization`

There is one, with subject `organization`. It holds the organization's name,
`website`, `description`, `primary_color`, `verified` (a verified issuer)
and `logo` (`{"path", "width", "height"}`). The logo's bytes are a
`document` at that path.

### `key`

This record introduces an export key. `subject` is the new key's `kid` and
`jwk` is its public JWK. Trust it once the record checks out against a key
you already trust.

### The revocation registry

- `registry_entry`: one per entry, with subject `registry_entry:<sequence>`,
  zero-padded.
- `checkpoint`: one per checkpoint, once anchored.
- `registry`: the page's fixed parts, such as `path`, `issuer`, `address`,
  page size and `how_to_verify`.

Serve the registry's pages at `/issuers/{issuer}/revocation-registry?cursor=`
from these records. A verifier checks the chain and the checkpoints against
the ledger, not a signature on the page.

### Kinds you don't know

Keep them, and count them in the chain. A later version of your server may
serve them.

## The change log

Every change to what a verification page shows writes one entry, in
sequence, starting at 1. An entry is:

```json
{"sequence": 42, "change": "revoked", "subject": "CRT-…", "version": 3,
 "record_hash": "<hex>", "actor": "organization"}
```

The `change` values are:

- for certificates: `issued`, `revoked`, `reinstated`, `corrected`,
  `renewed`, `replaced`, `erased`, `deleted`, `restored` (also when a
  restored certificate's file is drawn again), `anchored` and
  `program_renamed` (its program's name, which its page shows, changed);
- for everything else: `key_added`, `page_look_changed`,
  `document_changed`, `status_list_signed`, `registry_entry_added` and
  `registry_checkpoint_anchored`.

Later versions add more. What a change did is in its record, so a server
needs no list of them. The one a server may want to act on is `corrected`:
to keep the record a correction replaced, remember a `corrected` entry
that came without its record (a later change in the page carries it) and
keep the record you held when that later record arrives. The `actor` values are
`organization`, `recipient` and `staff`, and the field is absent when the
change was the system's.

- **An entry's hash** is the SHA-256 of the RFC 8785 canonical JSON of
  exactly these six fields, with `actor` as `null` when it is absent.
- **The chain** starts at 64 zeros (the genesis). After each entry it is
  `SHA-256(previous chain ‖ entry hash)`, over the two values' 32 raw bytes
  each.
- **A record's version** only goes up. Applying a record whose version is not
  higher than the one you hold changes nothing.
- **The head** is a signed record with `kind: "head"`, `sequence`, `chain`,
  `count` and `digest`. `count` is how many certificates are live.
  `digest` is the sum of the hashes of every live certificate's current
  record, each read as a 256-bit big-endian number, modulo 2^256, as hex.
  Keep it up as records change: subtract the old hash and add the new.
- **A baseline:** records built when a backup is turned on have no entries.
  They arrive in the first export, and the log continues from that export's
  head.

## Following the feed

`GET /api/v1/verification-changes?cursor=<last sequence you applied>&limit=<up to 1000>`

The answer is:

```json
{"data": [{"sequence": 43, "change": "…", "subject": "…", "version": 4,
           "record_hash": "…", "actor": "…", "record": "<compact JWS>"}],
 "meta": {"next_cursor": 43, "has_more": false, "head": "<signed head>"}}
```

An entry carries its `record` when the record is the subject's current one.
An entry that a later entry on the same page replaced carries only its hash.

Check every page before you store anything from it:

1. Sequences follow on from your cursor with no gap.
2. Each record is signed by a trusted key, and its hash, subject and version
   are the entry's. A `key` record introduces its key for the rest of the
   page.
3. The chain, recomputed from your chain through every entry, equals the
   head's `chain`. The head's `sequence` is the page's last.
4. After applying, your count and digest equal the head's.

Apply a page and your new cursor in one transaction. A crash then repeats
work and never skips it. If check 4 fails, your copy has drifted: take a
full export and reconcile. A cursor past the log's end answers 409.

Report where you stand, so the organization's dashboard shows it, with
`PUT /api/v1/backups/{backup}/position {"sequence": <cursor>, "chain": "<chain>"}`
(204). The dashboard tells the organization's Owners and Admins when a
backup has missed changes for an hour, or hasn't reported for an hour.

Webhooks are optional. An endpoint subscribed to the certificate events can
nudge your server to read the feed at once. Nothing depends on one: read
the feed every minute regardless.

## Full exports

Use a full export for the first copy, and to repair a copy that drifted or
lost its database.

1. `POST /api/v1/verification-exports` answers 202 with a `Location`. An
   export less than a day old is reused.
2. `GET` the location until `status` is `ready` (or `failed`). It then holds
   a `manifest`: the signed `head` the copy was taken at, and `parts`, each
   `{"url", "sha256", "size"}`.
3. Fetch each part from its `url`, a signed link valid for a day; asking for
   the export again gives fresh links. Check the part's SHA-256 before
   reading it. A part is gzipped JSON lines, each `{"record": "<compact JWS>"}`,
   with `key` records first.
4. Open every record. Apply newer versions over what you hold. Certificates
   you hold that the export lacks were removed at Certigniter: see
   [the archive](#what-we-recommend-a-server-does). Your count and digest
   must equal the manifest head's, and your cursor becomes its sequence.

## Checking a file against the XRP Ledger

A certificate's `anchor` lets anyone prove that its file existed and is
unchanged, without Certigniter:

1. **The leaf:** `SHA-256(0x00 ‖ file SHA-256)`, using the file's 32 bytes.
2. **The proof:** `anchor.proof` is a list of `{"side": "left"|"right", "hash"}`
   steps from the leaf up. At each step the node becomes
   `SHA-256(0x01 ‖ left ‖ right)`, with the sibling on its `side`. The
   result must be `anchor.root`. This is `certigniter-merkle-v1`
   (`anchor.algorithm`).
3. **The ledger:** look up `anchor.transaction` with the `tx` method on an
   XRP Ledger server for `anchor.network` (`mainnet`, `testnet` or
   `devnet`). It must be:
   - validated, with `TransactionResult` `tesSUCCESS`;
   - sent from `anchor.account`;
   - in ledger `anchor.ledger_index`.

   Its `Data` field is the upper-case hex of the RFC 8785 canonical JSON
   `{"alg": "certigniter-merkle-v1", "root": "<root>", "v": 1}`. That root
   must be `anchor.root`.

Look up each transaction once and keep the answer: the ledger never changes
a validated transaction. Re-check a sample now and then, so that stored
answers that were tampered with are found.

Rust teams can use our own code: `crates/ledger` (`merkle`, `anchor`,
`canonical_json`) and `crates/trust` (JWS, Ed25519, Data Integrity, badge
PNGs).

## Versioning

- **`format` only grows.** Within format 1, changes are additive: new
  fields, new kinds, new `change` values. A server that meets a `format`
  higher than it reads must stop applying records, say so loudly, and keep
  serving what it has.
- **The API is `/api/v1`.** Removals are announced with the `Deprecation`
  and `Sunset` headers first.

## What a server must answer

These are the paths a verification domain answers at Certigniter, so a
scanned QR code can't tell the difference. Everything else answers 404,
including certificates of other organizations and any that are erased or
deleted.

| Request | Answer |
| --- | --- |
| `GET /verified-certificates/{certificate}` | 200, an HTML page showing at least the serial, the recipient's name, the program, the dates and the standing (valid, expired, revoked or replaced), and when the copy was last updated. |
| `GET /verified-certificates/{certificate}?via=qr` | The scan is counted, then a redirect to the page. |
| `GET /verified-certificates/{certificate}/pdf` | 503 with `Retry-After`, and a page saying the file returns with Certigniter and any copy can be checked meanwhile. |
| `GET /verified-certificates/{certificate}/proof` | 200 JSON `{"certificate", "algorithm", "file", "anchor"}`, from the record. 404 while it isn't anchored. |
| `GET /verified-certificates/{certificate}/credential` | 200, `credential_document` as JSON (`application/vc`). 404 without one. |
| `GET /verified-certificates/{certificate}/badge` | 200 `image/png`: the achievement's image (the `document` at the credential's `credentialSubject.achievement.image.id` path) with `credential` in an `iTXt` chunk keyed `openbadgecredential`. 404 without one. |
| `GET /verification` | 200, a page to look a certificate up by its id (`?certificate=` redirects to its page) and check a file. |
| `POST /file-checks {"sha256"}` | 200 JSON `{"result", "certificate", "page"}` for the live certificate whose `file.sha256` it is, or `{"result": "not_found"}`. `result` is `valid`, `expired`, `revoked` or `replaced`. A malformed hash answers 422. |
| `POST /badge-checks {"credential"}` | The same answer, for a VC-JWT identical to a record's `credential`, or a JSON credential whose Data Integrity proof checks out against the issuer's DID document as you hold it. |
| Every `document` path | 200 with its `content_type`, [byte for byte](#exact-bytes). |
| `GET /issuers/{issuer}/revocation-registry` | The registry's pages, from its records. |

A `revoked` certificate whose record says `replaced: true` stands as
`replaced`. A live certificate whose `expires_at` has passed by your clock
stands as `expired`.

Every page carries a line saying whose backup it is and when it was last
updated: revocations made since then aren't shown, and verifiers deserve to
know.

### Exact bytes

DID documents, status lists and credentials are checked by verifiers
against their signatures. Serve a `document`'s body exactly as it arrived
(decoded from base64 when `encoding` says so). Serve
`credential_document` and `credential` exactly as the record holds them.
Never re-serialize JSON you serve as a document.

## What we recommend a server does

Our server does all of these. A server without them still conforms, but it
protects the organization less.

- **Archive, don't drop.** When a certificate is erased or deleted at
  Certigniter, or a correction replaces its record, keep the earlier signed
  record apart, never served. Then a mistake, or a fault on our side, can
  be undone with `POST /api/v1/certificate-restorations {"record": "<jws>"}`,
  which an Owner confirms in the dashboard. Let the archive be emptied only
  on purpose: our server needs a code emailed to the archive's owners.
- **Guard against mass removals.** If one sync would remove more than a
  small share of the certificates (ours: 2% or 100, whichever is smaller,
  and at least one), hold back the removals past that and keep serving
  those certificates until someone decides. Hold back removals only:
  revocations, new certificates and corrections keep syncing, so a held
  removal never hides a revocation.
- **Prove you are in step.** Compare your count and digest with every signed
  head, and run a full check now and then: every record's signature, every
  proof against its root, a sample of anchors against the ledger, and the
  count and digest worked out again from the records.
- **Show when you last synced** on every page, and alert someone when a sync
  has failed for an hour, when a check finds a problem, when removals are
  held back, and when Certigniter stops answering (with the steps to switch
  over).
- **Send the checks back.** Log the scans and checks you answer, and when
  Certigniter is back, send them with `POST /api/v1/verification-events`
  (with an `Idempotency-Key`), so the organization's analytics have no hole.
  Don't count link previews and crawlers, and count a visitor's reloads
  once.
- **Be ready to switch over.** Serve the same pages on a second hostname
  (such as `backup.credentials.example.com`) so the organization can check
  its backup at any time. Keep the verification domain's DNS TTL at five
  minutes. Keep a TLS certificate for the real domain ready in advance (an
  ACME DNS-01 challenge, or the organization's own proxy): one can't be
  obtained over HTTP once the domain is already broken.

## The conformance checker

Watchfire's binary checks any server, ours or yours:

```shell
WATCHFIRE_CERTIGNITER_URL=https://certigniter.com WATCHFIRE_API_KEY=<backups key> \
  certigniter-watchfire backup:conformance --server https://backup.credentials.example.com --sample 50
```

It takes a fresh export, checks every record's signature, then walks a
random sample of certificates and every document on your server. For each
certificate it checks:

- the page and its serial;
- the PDF path's 503 and `Retry-After`;
- the proof;
- the credential and the badge;
- both checks' answers;
- that an unknown id answers 404.

Each wrong answer is named with its path. Run it against the sandbox
first, then against the live organization's backup before you rely on it.

`backup:drill` on our server walks its own standby hostname against its own
copy, without asking Certigniter, as a rehearsal.

## What can't happen while Certigniter is down

No certificate is issued, revoked or corrected, and no email is sent. A
revocation made after a backup's last sync isn't in it, which is why every
page says when it was last updated. Downloading a certificate's PDF waits
for Certigniter: the backup holds its hash, not the file. Anyone holding a
copy can still check it.
