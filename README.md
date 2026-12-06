# File Xtream — Independent Creator Preview v0.2

A standalone general-audience creator Mini App. This package does not contain or modify the existing forwarding bot, its database, advertising placements, or webhooks. Use a separate bot, domain, database and credentials. No advertising is integrated; the app does not attempt to circumvent advertising reviews.

## Included
- Original premium cream and forest-green homepage with five local illustrations.
- Telegram signed Mini App authentication; creator applications and administrator approval/suspension.
- Separate workspace per creator; optional connection of a dedicated creator bot's menu (no webhook replacement for connected creator bots).
- Curated video catalog and actual built-in MP4 player. The package contains one original 8-second welcome clip. Only items in the operator-controlled catalog are eligible for publication; arbitrary user uploads and external URLs are not accepted.
- Review-before-publication, share links, report-triggered publication hold, report resolution and reapproval, audit trail, and public policy pages.
- Encrypted bot credentials, signed sessions, CSRF protection and basic rate limits.

External SaveFiles API and embedding are disabled in this preview. A provider integration needs independent verification of content safety, rights, ads, and playback before public launch. Do not submit a preview as though it already supports live external libraries. The platform does not share advertising approval or traffic with other services.

## Test locally

Python 3.11+ recommended. Install dependencies and run locally:

```sh
pip install -r requirements.txt
DEMO_MODE=1 uvicorn app:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000. Select Demo owner, submit an application, sign out, choose Demo admin and approve the application. Sign in as Demo owner, import the reviewed catalog, and submit its sample video. Sign in as Demo admin and publish the video. The public catalog and share page now play the included clip. A report puts the item on hold immediately, and the admin must resolve all reports before republishing.

Demo authentication is for localhost testing only. Never deploy DEMO_MODE=1 publicly.

## Independent deployment

A real launch requires its own dedicated platform bot, HTTPS origin and persistent database. Use `.env.example` as the configuration template, create independent secrets with `python generate_secrets.py` after installing dependencies, and set all production environment variables privately. `ADMIN_IDS` is a comma-separated list of numeric Telegram administrator IDs. Do not share credentials or reuse secrets from another service. The Docker image listens on port 8000; health check GET `/health`. Docker Compose is provided for local/VPS use. When using a hosted service, arrange persistent storage for `DB_PATH` and secure backups; ephemeral storage can lose data. Use one instance with SQLite. The dedicated platform bot's `setup_bot.py` configures its own webhook; it must not be run against an unrelated bot. A live Telegram connection and browser/mobile compatibility remain untested.

## Before an advertising review

Publish accurate content rules, privacy and terms pages; finalize operator contact and data retention/deletion procedures. Confirm the ad network permits the actual content, source, placement and traffic. Submit the real independent platform for review; do not redirect approved placements to other products. No approval is guaranteed.

## Tests

```sh
python -m unittest discover -s tests -v
```

Three automated tests cover homepage/policy pages, authentication signature, approval, catalog playback, reporting holds, and suspension. Live deployment and live Telegram integration have not been tested.
