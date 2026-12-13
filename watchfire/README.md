# Certigniter Watchfire

The verification backup server for Certigniter Enterprise. Like the fire a
guard keeps lit through the night, it stays on while Certigniter is up and
takes over when Certigniter is down.

A copy of an organization's verification records, kept on its own servers,
that serves its certificates' verification pages when Certigniter is down.
What any backup server must do, and how it stays in step with Certigniter,
is in `docs/backup-specification.md`, written for teams building their own.

## Running it

You need an API key with only the `backups` scope, made by an Owner or
Admin under Settings > API keys at Certigniter.

### With Docker

```sh
docker run -d --name certigniter-watchfire -p 127.0.0.1:8080:8080 -v watchfire-data:/data \
  -e APP_KEY=base64:$(openssl rand -base64 32) \
  -e APP_URL=https://backup.credentials.example.com \
  -e WATCHFIRE_API_KEY=cig_… -e WATCHFIRE_NAME="Registrar's server" \
  -e WATCHFIRE_ORGANIZATION="Example University" \
  -e WATCHFIRE_ARCHIVE_OWNERS=registrar@example.com -e WATCHFIRE_ALERT_EMAILS=it@example.com \
  ghcr.io/moktech-africa/certigniter-watchfire:latest
```

The image migrates, then runs the server and the scheduler together,
without root. Its database is SQLite, one file on the `/data` volume, so
there is nothing else to install. Keep `APP_KEY` the same across restarts.
It listens on this machine alone (`127.0.0.1:8080`) for your HTTPS proxy to
reach. To build the image yourself, from the root of the Certigniter
repository: `docker build -f watchfire/Dockerfile -t certigniter-watchfire .`

### Another database

SQLite is the default because it needs no setting up, and it is enough:
the copy is a few GB at most and one server writes to it. If you would
rather keep the records in a database server you already run and back up,
make an empty database for Watchfire and set two variables (`-e` with
Docker, or in `.env`):

| Database   | `DB_CONNECTION` | `DATABASE_URL`                                              |
| ---------- | --------------- | ----------------------------------------------------------- |
| SQLite     | `sqlite`        | `sqlite://storage/app/database.sqlite?mode=rwc&journal_mode=wal` |
| PostgreSQL | `postgres`      | `postgres://watchfire:password@db.example.com:5432/watchfire` |
| MySQL      | `mysql`         | `mysql://watchfire:password@db.example.com:3306/watchfire`    |

The migrations make the tables on the first start (`migrate --force`, which
the Docker image runs by itself). The user needs to own that one database
and nothing more. A password with `@`, `/` or `:` in it is percent-encoded
in the address. With Docker and another database the `/data` volume isn't
used. To move from one database to another, start on the new one and let
it take a fresh copy from Certigniter; the admins, settings and activity
log stay behind, so make the admins again with `admin:create`.

### Behind your proxy

The server speaks plain HTTP and expects a proxy or load balancer in front
of it to hold the TLS certificate. Tell it which proxy to believe:

```sh
WATCHFIRE_TRUSTED_PROXIES=10.0.0.0/8      # your proxy's address or network, comma separated
WATCHFIRE_TRUSTED_PROXIES=*               # or whichever single proxy calls it
```

Without it the server ignores `X-Forwarded-For`, which is the safe default
but means every visitor looks like the proxy: they share one rate limit,
so a busy day answers 429, and the activity log shows the proxy's address
for every sign-in. With a CDN in front of the proxy as well, list both
networks rather than `*`.

### From a release

Each release has a Linux archive for x64 and arm64, a Sigstore bundle
beside each and `SHA256SUMS`. Check an archive before you run it:

```sh
cosign verify-blob --bundle certigniter-watchfire-linux-x64.tar.gz.sigstore.json \
  --certificate-identity-regexp '^https://github.com/MokTech-Africa/.+/watchfire-release.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  certigniter-watchfire-linux-x64.tar.gz
```

1. Unpack it, copy `.env.example` to `.env` and fill it in. It keeps its
   records in a SQLite file unless you name [another database](#another-database).
2. Set `APP_KEY` (any 32 random bytes as `base64:…`) and run the migrations:
   `./certigniter-watchfire migrate --force`.
3. Start the server, and the scheduler, which syncs every minute, sends
   alerts and runs a verify each day: `./certigniter-watchfire serve` and
   `./certigniter-watchfire schedule:work`, under your process manager. Start
   both from the unpacked folder (it holds `public/` and `resources/`), or
   set `APP_BASE_PATH` to it.

On its first sync the server makes its backup at Certigniter (named
`WATCHFIRE_NAME` on the dashboard, under Settings > Verification backups),
takes a full copy and follows the change log from then on.

### Commands

The commands do everything the admin panel does:

- `backup:status`, and `backup:sync` (`--repair`, `--accept-removals`);
- `backup:verify`: every record's signature and proof, and the count and
  digest worked out again; `--ledger` also asks the XRP Ledger again about
  a sample of anchors (`--sample`). Each anchor is looked up once when it
  arrives;
- `backup:alerts`: what needs someone, told by email and webhook; the
  schedule runs it every five minutes;
- `backup:drill`: walks the standby hostname (`WATCHFIRE_STANDBY_URL`, or
  `--url`) as a verifier would, against this server's own copy, as a
  rehearsal of switching over;
- `backup:conformance --server <url>`: checks any backup server, this one or
  one your team built, against a fresh export from Certigniter;
- `backup:health`: whether the server on this machine answers and its
  database opens, for a container's health check. The Docker image uses it;
- `archive:list`, `archive:restore {certificate}` and `archive:empty`;
- `admin:create`, `admin:list`, `admin:remove {email}` and
  `admin:password {email}`: the panel's admins;
- `admin:activity`: the activity log, newest first (`--limit`), and
  whether it holds together (`--verify`, which also prints the last hash).

### Alerts

`WATCHFIRE_ALERT_EMAILS` and `WATCHFIRE_ALERT_WEBHOOK_URL` are told when:

- Certigniter has not answered for an hour, with the steps to switch over;
- syncs have failed for an hour for another reason, or none has run;
- removals are held back;
- a verify finds a problem, or the XRP Ledger contradicts an anchor.

Each problem is told when it starts, once a day while it lasts, and when
it ends. The admin panel's overview shows the same.

### While Certigniter is down

The server keeps a log of the scans and checks it answers, and sends it to
Certigniter after the next sync that works, so the organization's
analytics have no hole. Link previews and crawlers aren't counted, and a
visitor's reloads count once.

## Switching over

For the IT team that runs the server. The verification domain is the one
the organization's certificates print in their QR codes and links (say
`credentials.example.com`); at Certigniter it is a CNAME to us.

### Before you need it

1. Run the server on a second hostname, `backup.credentials.example.com`,
   behind your HTTPS proxy, and set `WATCHFIRE_STANDBY_URL` to it.
2. Have the proxy hold a TLS certificate for the verification domain too,
   got by a DNS challenge (ACME DNS-01) or from your own certificate
   authority. Once the domain points nowhere useful, a certificate can't be
   got by HTTP. Make sure the domain's CAA record allows the authority you
   use as well as ours.
3. Set the domain's CNAME TTL to five minutes, so a switch takes minutes.
4. Set `WATCHFIRE_ALERT_EMAILS` (or the webhook) to people who can change DNS.
5. Rehearse: `certigniter-watchfire backup:drill` walks a sample of
   certificates on the standby hostname as a verifier would. Run it after
   every upgrade, and at least once a quarter.

### When Certigniter is down

The alert "Certigniter has not answered for an hour" says when the last
sync worked. Then:

1. Check `certigniter-watchfire backup:status`: the last sync, and whether
   removals are held back. Revocations made after that sync aren't in the
   copy; the pages say when they were last updated, so verifiers know.
2. Point the verification domain at the server: change its CNAME (or A
   record) from Certigniter to your proxy. Scans reach the server within
   the TTL.
3. Open a certificate on the real domain to check, and drop its PDF on
   `/verification`.

While it serves, the pages say they come from your backup, downloading a
PDF answers that the file returns with Certigniter (any copy can still be
checked), and issuing, revoking and correcting wait for Certigniter. The
server keeps a log of scans and checks.

To have no person in the loop, use your DNS provider's health-checked
failover between Certigniter and the server instead; it also switches back
by itself.

### When Certigniter is back

1. Point the domain back at Certigniter.
2. The server keeps syncing as before: it catches up from the change log
   and sends Certigniter the scans and checks it answered. The alert tells
   you it has ended.

## The admin panel

At `/admin`. Each admin signs in with their own email address and a
password of at least 12 characters. Until the first admin exists the panel
is off and answers 404, so make one on the server:

```sh
./certigniter-watchfire admin:create
```

(`docker exec -it certigniter-watchfire certigniter-watchfire admin:create` in Docker.)
After that, admins add and remove each other under **Admins**; nobody can
remove themselves, so the panel always keeps one. Every admin can do
everything. For someone locked out, `admin:password {email}` sets a new
password and signs them out everywhere. Keep sessions in the database
(`SESSION_DRIVER=database`), so signing out ends them, and serve the server
over HTTPS only.

- **Overview:** what needs attention first, then the figures; syncs,
  repairs and verifies on request.
- **Certificates:** what the server serves, searched by ID, serial or name.
- **Held removals:** the removals the guard held back. Accept the ones
  that were meant (they move to the archive) and reject the ones that
  were not (they stay served), one at a time, the ones ticked, or all
  that match. A rejected removal is listed under Rejected, where you can
  ask Certigniter to restore the certificate or accept the removal after
  all. `backup:sync --accept-removals` accepts only the ones nobody
  rejected.
- **Archive:** listed, restored and emptied. Emptying still needs the code
  emailed to the archive's owners.
- **Sync history:** every sync, filtered by outcome and kind.
- **Activity:** see below.
- **Admins:** who may sign in, and your own password.
- **Settings:** see below.

### The activity log

Every sign-in, failed sign-in and sign-out is recorded, and so is every
change made in the panel or with a command: syncs and repairs asked for,
verifies, held removals accepted or rejected, restorations asked for,
archive codes and emptyings (including codes that didn't work), settings
changed, and admins added, removed or given a new password. Each event
says who did it (the admin, or `console (user)` for a command), when, and
from which address and browser. The schedule's own syncs are in the sync
history instead.

Events are only ever added. Each keeps the JSON it was written as and the
hash of the event before it, and its own hash covers both, so an event
that is edited or taken out of the middle breaks the chain: the Activity
page and `admin:activity --verify` say where. Taking away the newest events
leaves a shorter chain that still holds together, so keep the last hash
that `admin:activity --verify` prints somewhere else now and then (a
ticket, a password manager, the change log of your runbook); a later log
that no longer contains it was cut short. Removing an admin keeps what
they did, under the name they had.

## Security

What the server does by itself, so you know what is left to you:

- **Certigniter is reached over HTTPS only.** `WATCHFIRE_CERTIGNITER_URL`
  must start with `https://` (or be this machine, for development), and
  the API key is sent to that host and no other, whatever an answer says.
- **Nothing is stored unchecked.** Every record's signature, every page's
  chain and signed head, and every export part's hash are checked first.
  The keys are trusted the first time they are fetched from that address;
  after that a key is only accepted when one already trusted signs it in.
- **Webhooks** need a valid Standard Webhooks signature no more than five
  minutes old, and can only start a sync.
- **Browsers are told to run only the server's own files:** a
  Content-Security-Policy with no inline scripts and nothing from other
  sites, no framing, no MIME sniffing, and HSTS when the request came over
  HTTPS. Documents and logos are served sandboxed.
- **Every route is rate limited** per address, sign-in most tightly, and
  a wrong password takes as long to refuse as an unknown email address.
- **The code that empties the archive** is six digits, lasts ten minutes,
  can be tried five times, and stops working when a newer one is sent.
- **Everything admins change is in the activity log**, which shows if it
  was altered.

What is yours: TLS at the proxy, `WATCHFIRE_TRUSTED_PROXIES`, keeping
`APP_KEY`, the API key and the database (its file, or its password)
private, backups of it, and who has a shell on the machine. Someone with a shell can delete the database; the
copy at Certigniter and `backup:sync --repair` are the way back.

## Making it yours

**Settings** in the panel changes its look for everyone who signs in,
without touching a file:

- the panel's name and your logo, which stands beside Certigniter's (upload
  a PNG, JPEG or WebP of up to 512 KB, or use the logo Certigniter sent);
- light, dark, or whichever the device uses;
- the accent colour (Certigniter's umber unless you pick one or set your
  own), the greys' tone, and the navigation's colour;
- the navigation across the top or down the side, whether it stays in
  view while the page scrolls (it does unless you say otherwise), density,
  and how many rows a list shows.

## Changing the pages themselves

The panel is plain HTML, Tailwind and a little JavaScript, with nothing to
install to change it:

- **Pages:** `resources/views/admin/*.html`, Jinja templates. They are read
  from disk: a change shows after a restart, or at once with `APP_DEBUG=true`
  (never in production). `partials/ui.html` holds the pieces they share:
  icons, status chips, tabs, the pager, the drawings for empty lists.
  The public pages are in `resources/views/site/`.
- **Colours and components:** `resources/css/admin.css`. Every colour is
  named for what it does (`text-ink`, `bg-canvas`, `border-line`,
  `bg-primary`) and written once as `light-dark(<light>, <dark>)`, so a
  template never needs a `dark:` class; change a value there and every
  page follows. The same file holds the few components (`.btn`, `.input`,
  `.card`, `.tbl`, `.chip`, `.tabs`).
- **Building the styles:** they compile into `public/admin/admin.css`.
  After changing `admin.css` or using a Tailwind class the templates
  didn't use before, rebuild with Tailwind's standalone CLI (one file, no
  Node):

  ```sh
  tailwindcss -i resources/css/admin.css -o public/admin/admin.css --minify
  ```

  In the Certigniter repository, `node watchfire/scripts/build-admin-css.mjs`
  does the same with the Tailwind it already has.
- **Behaviour:** `public/admin/admin.js`, plain JavaScript. Every page
  works without it; it adds confirm dialogs, stops double submits, shows
  relative times, handles lists' checkboxes and previews a setting before
  it is saved.

The panel needs a browser from 2024 or later (it uses CSS `light-dark()`).

The pages' Content-Security-Policy allows scripts, styles, images and fonts
from this server only. Put a script in a file under `public/` and load it
with `<script src>`: an inline `<script>` or one from another site won't
run. To load from elsewhere, change the policy in `src/http/security.rs`.

## The public pages

What verifiers see: a certificate's page (`/verified-certificates/{id}`),
its Open Badge (`/badge`, the achievement's image with the credential baked
in) and credential (`/credential`), its ledger proof (`/proof`), and
`/verification`, where they drop or choose the PDF they hold, or look a
certificate up by its ID. Badges are checked at `POST /badge-checks`. A dropped file never leaves the visitor's
device: the browser works out its SHA-256 and only that is checked.

They are templates too, in `resources/views/site/`, sharing the panel's
stylesheet and wearing the look its Settings give (colours, light or
dark, your uploaded logo, else the one Certigniter sent). What the file
check says for each outcome is a `<template>` in `verification.html`, so
its words change without touching `public/verification.js`.

## Security and licence

To report a vulnerability, see [SECURITY.md](SECURITY.md): privately,
through the repository's Security tab, never in a public issue.

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE)
or the [MIT license](LICENSE-MIT), at your option. Unless you say
otherwise, anything you contribute is licensed the same way, with no
further terms.
