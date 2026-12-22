# Automated data removal

`pts.removal` sends real removal requests to data brokers and tracks them until they are done.

## How a request flows

1. **Campaign.** You create a campaign with your profile (names, emails, phones, addresses, date of birth, and listing URLs you found) and pick brokers: every curated broker plus the registered data brokers from the f\*ck_data_brokers list by default, with apps and phone companies as opt-in groups. The profile is encrypted at rest when `PTS_REMOVAL_PROFILE_KEY` is set.
2. **Routing.** Each broker in the catalog lists its removal methods in order. The engine takes the first one it can automate:
   * **Email**: a legal request under the privacy law of the place you live (your first address), for 55+ places: GDPR, UK GDPR, CCPA and 18 other US state laws, PIPEDA, Quebec Law 25, LGPD, and more. Elsewhere it is a request under the company's own privacy policy. It only includes the fields that broker needs, and it is sent from your own mailbox over SMTP. Apps and phone companies get a limited request that keeps your account and service.
   * **Web form**: a headless Chromium fills the opt-out form, ticks required "I am this person" boxes, submits it, and keeps screenshots as evidence.
   * **Registered privacy email, as a last resort**: when a curated broker's own routes can't be automated (captcha, phone call, missing listing URL, failed form), the privacy email the company filed with the California, Oregon or Texas registry (from f\*ck_data_brokers) gets a legal request instead. It only needs your name and email.
   * Anything left with a **captcha, ID upload, phone call, bot wall, unknown required field or multi-step search** and no email becomes a **manual task** with the link and the values to paste in.
   * If the profile lacks a required field (often the listing URL), you get a **missing-info task**. Updating the profile retries the request.
3. **Replies.** Every 15 minutes the IMAP inbox is read (read-only). Replies are matched by the `[Ref PTS-…]` tag in the subject, by `In-Reply-To`, or by the sender's domain. Each reply is classified as confirm-link, completed, no-record, rejected, needs-info, use-form, acknowledged, bounced or unknown, using our rules plus the reply phrases collected by f\*ck_data_brokers.
   * "We hold no data about you" (**no-record**) closes the request with nothing for you to do. A refusal still becomes a task.
   * A bounce, or a company that only takes its own web form, becomes a task with a link to that company's privacy page.
   * Confirmation links are opened automatically, but **only on the broker's own domains** (`PTS_REMOVAL_AUTO_CONFIRM_LINKS`).
   * Requests for ID or more information become tasks. You decide what to share.
4. **Follow-ups.** When the legal deadline of the law used passes (30 days for GDPR and PIPEDA, 45 for CCPA and most US state laws, and so on) plus a grace period, a follow-up is sent in the same email thread. After `PTS_REMOVAL_MAX_FOLLOWUPS` follow-ups, you get an escalation task naming the regulator to complain to and how to file. Form-only brokers get a "check the listing is gone" task instead.
5. **Re-checks.** Listings come back. For people-search sites, the app looks for your listing again 45 days after a removal (`PTS_REMOVAL_VERIFY_AFTER_DAYS`) and every 45 days after that. If it's back, the request reopens, is sent again and you get an alert; if the check can't tell, you get a to-do. Other companies are simply asked again after their `recheck_days` (90 by default). See [monitoring.md](monitoring.md#re-checking-removed-listings).

Every send, form submission and confirmation link is written to the audit log.

## Campaigns from scans

When a scan finishes and finds something removable, its page shows a **Request removal** button. It opens a campaign form that is already filled in:

* **Data brokers** the scan found you on (`people.listing` findings), with the listing URL each one's opt-out form needs.
* **Other people-search sites** that aren't in the catalog. Each becomes a task to remove the listing, with a link to the exact page.
* **Accounts** found under your usernames. Each becomes a "review or delete this account" task. Accounts guessed only from your name start unticked.
* **Breached services**. Each becomes a task to delete your data there and to change reused passwords.
* Your **name, emails, phones, address and usernames** from the scan pre-fill the profile, and the address is split into street, city, state and postal code.
* Every other catalog broker, ticked by default, because people-search sites block most automated searches.

You review the list, confirm that you are the person scanned (or authorised to act for them), and start. Nothing is sent before that. The campaign's creation is recorded in the audit log along with the scan it came from.

## Safety

`PTS_REMOVAL_DRY_RUN` defaults to **true**. In dry-run mode emails are rendered into an in-memory outbox and forms are filled and screenshotted, but nothing is sent or submitted. Set it to `false` only when SMTP is configured and you're ready.

## Each user's own email

Every user can send requests from their own email account under **Data removal → Email settings**. Brokers then reply straight to that user, and the user's inbox (IMAP, optional) is read to track replies and open confirmation links. Saving sends a test email to the user's own address, and the IMAP login is checked too. That test is sent even in dry-run mode, because it only goes to the user.

* Passwords are encrypted with `PTS_REMOVAL_PROFILE_KEY`, or with a key derived from `PTS_SECRET_KEY` when no profile key is set. The API and pages never show them again.
* Users without their own account use the server mailbox from the `PTS_REMOVAL_SMTP_*` settings. Set `PTS_REMOVAL_SERVER_MAILBOX_FALLBACK=false` to require everyone to bring their own.
* Replies are matched only within the inbox owner's own requests. The server inbox only handles users who have no mailbox of their own.
* To stop users from making the server connect to its own network, mail servers on private or loopback addresses are refused, except for admins or when `PTS_REMOVAL_ALLOW_PRIVATE_MAIL_HOSTS=true` is set. Proton Mail Bridge on localhost, for example, needs one of those.
* `PTS_REMOVAL_DRY_RUN` stays server-wide.

API: `GET|PUT|DELETE /removal/api/mailbox` and `POST /removal/api/mailbox/test`.

## Configuration

| Variable | Default | |
|---|---|---|
| `PTS_REMOVAL_DRY_RUN` | `true` | Must be `false` to send anything |
| `PTS_REMOVAL_SMTP_HOST` / `_PORT` / `_USERNAME` / `_PASSWORD` | | Your mailbox's SMTP server |
| `PTS_REMOVAL_SMTP_SECURITY` | `starttls` | `starttls`, `tls` (port 465) or `none` |
| `PTS_REMOVAL_FROM_ADDRESS` / `_FROM_NAME` | | Requests come from here, and replies go here |
| `PTS_REMOVAL_BCC_SELF` | `true` | Keep a copy of each request in your mailbox |
| `PTS_REMOVAL_SERVER_MAILBOX_FALLBACK` | `true` | Users without their own mailbox use the server one |
| `PTS_REMOVAL_ALLOW_PRIVATE_MAIL_HOSTS` | `false` | Let non-admins use mail servers on private addresses |
| `PTS_REMOVAL_IMAP_HOST` / `_PORT` / `_USERNAME` / `_PASSWORD` / `_FOLDER` | | Reply tracking. Leave the host empty to disable it |
| `PTS_REMOVAL_AUTO_CONFIRM_LINKS` | `true` | Open broker confirmation links automatically |
| `PTS_REMOVAL_MAX_FOLLOWUPS` | `2` | Follow-ups sent before escalating |
| `PTS_REMOVAL_PROFILE_KEY` | | Fernet key from `python -m pts.removal.cli genkey`. **Required for the hosted service** |
| `PTS_REMOVAL_BROWSER_EXECUTABLE` | | Path to Chrome/Chromium if Playwright's bundled browser isn't installed |
| `PTS_REMOVAL_EVIDENCE_DIR` | `./data/removal-evidence` | Form screenshots |
| `PTS_REMOVAL_EXTRA_CATALOG` | | Extra YAML catalog merged over the built-in one |
| `PTS_REMOVAL_INCLUDE_FDB_BROKERS` | `true` | Add the f\*ck_data_brokers company list to the catalog |
| `PTS_REMOVAL_FDB_BROKERS_FILE` | `./data/removal/fdb-brokers.json` | Newer copy of that list from `update-brokers`; the bundled copy is used when it's missing or broken |
| `PTS_REMOVAL_MAX_EMAILS_PER_DAY` | `10` | Default number of emails each user sends per 24 hours, follow-ups included (`0` for no limit). Each user can change their own in Email settings. The rest are sent automatically every day until the campaign is done |

For Gmail or Outlook, use an app password. Provider limits are around 500 messages per day, but sending few emails a day keeps your mailbox from being flagged as spam. With the default of 10 a day, a full campaign of about 700 companies goes out automatically over a couple of months; raise the limit to go faster.

Each user sets their own limit under **Data removal > Email settings > Daily email limit**, or with `PUT /removal/api/email-limit`. Blank follows `PTS_REMOVAL_MAX_EMAILS_PER_DAY`, and `0` means no limit. Users who send from the server's shared address can lower the limit but not go above the server default, unless they are admins. After raising it, waiting requests go out at the next hourly run.

## Broker catalog

`src/pts/removal/data/brokers.yaml` ships with 29 curated brokers: people-search sites, Acxiom, ZoomInfo, face-search engines, and California's DROP platform. 23 of them have an automatable route. Each entry records the opt-out URL or address, the fields it needs, and whether it uses captchas, ID checks, phone checks or email confirmation.

To add **every broker registered in California** (several hundred, each with a privacy email), download the registry CSV from https://cppa.ca.gov/data_broker_registry/ and run:

```
python -m pts.removal.cli import-ca-registry registry.csv -o data/ca-brokers.yaml
export PTS_REMOVAL_EXTRA_CATALOG=data/ca-brokers.yaml
```

Other commands: `check-catalog` validates and summarises the catalog, and `preview <broker> profile.json` prints a request email without sending it.

### Companies from f\*ck_data_brokers

[f\*ck_data_brokers.py](https://github.com/gary23w/f-ck_data_brokers) (MIT, by gary23w) keeps a list of 1,782 companies with their privacy email and rights page. After dropping its duplicates and the companies already curated here, about 985 are added to the catalog with ids starting `fdb-`. Each gets an email route first, then a manual route to its privacy page. Companies that upstream marks as answering only residents of some places are only included for people who live there. The data and its license are in `src/pts/removal/fdb/` (see `UPSTREAM.md`).

To refresh the list from upstream without upgrading the app:

```
python -m pts.removal.cli update-brokers
```

It downloads the latest `brokers.json`, checks it, and replaces `PTS_REMOVAL_FDB_BROKERS_FILE` only if it is valid. Restart the app and worker to use it.

Opt-out pages change often. Entries carry `last_verified`. When a form stops working, the request falls back to a manual task, so nothing is lost silently.

## Pages and API

Pages: `/removal/` (to-do list of manual tasks, grouped by kind with a "do all" button per group, and campaigns), `/removal/new`, `/removal/campaigns/{id}`.

JSON API, under `/removal/api`:

`GET /brokers` · `GET /status` · `POST /campaigns` · `GET /campaigns` · `GET /campaigns/{id}` · `GET|PUT /campaigns/{id}/profile` · `POST /campaigns/{id}/run` · `DELETE /campaigns/{id}` · `GET /requests/{id}` (with event history) · `POST /requests/{id}/retry` · `GET /tasks?status=open` (with values to paste) · `POST /tasks/{id}` `{"outcome": "submitted"|"completed"|"dismissed"}`

Users only see their own campaigns and tasks. Admins can see campaigns but not other people's profiles.

## Jobs (arq)

`run_removal_campaign(ctx, campaign_id)` runs on demand. `poll_removal_replies` runs every 15 minutes. `send_removal_followups` runs daily at 14:00 UTC and also re-queues re-checks. `continue_removal_campaigns` runs hourly and sends requests held back by the daily email limit.
