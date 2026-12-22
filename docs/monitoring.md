# Monitoring and alerts

The **Monitoring** page turns one-off scans into ongoing protection. It has three tabs.

## Scheduled scans

Pick a scan type, what to scan and how often (every day, week, 2 weeks or month). Each run
is an ordinary scan in your list, so you can open its report as usual. You can also press
**Watch for changes** on any finished scan to schedule it.

- The first run sets the baseline. Every later run is compared with the previous scan of the
  same thing, and anything new raises an alert: a new account, a new people-search listing,
  a new web page showing your address.
- New data breaches get their own alert, also for scans you start by hand.
- The table shows the last run, the next run, and how many findings appeared (+) or went
  away (−) last time. **Run now**, **Pause** and **Remove** work on each row.
- File metadata scans can't be scheduled, since they check an uploaded file.

Scheduled scans need the background jobs. In a hosted install that's the `worker` service
in `docker-compose.yml`. A single install (`pts serve`) runs them inside the app, so they
run while the app is open.

## Notifications

Every alert is kept on the **Alerts** tab. Add a channel to get them elsewhere too:

| Type | What you need |
|---|---|
| Email | An address. Alerts are sent from the email account under **Data removal > Email settings** (or the server mailbox in a hosted install). |
| ntfy | A topic name nobody can guess, on ntfy.sh or your own ntfy server. Subscribe to the same topic in the ntfy app. Add an access token for protected topics. |
| Discord | A channel webhook URL (`https://discord.com/api/webhooks/…`). |
| Slack | An incoming webhook URL (`https://hooks.slack.com/services/…`). |

For each channel you choose what to be told about:

| Alert | On by default |
|---|---|
| A scheduled scan found something new | yes |
| A new data breach includes you | yes |
| A removed listing came back | yes |
| A company answered a removal request | yes |
| New to-dos in Data removal | yes |
| A scan you started has finished | no |

Several alerts of one kind from the same run are merged into one message, for example
"6 new to-dos in Data removal". **Send test** checks a channel; a failing channel shows its
last error and the alert history shows where each alert went.

Channel settings (addresses, webhook URLs, tokens) are encrypted with a key derived from
`PTS_SECRET_KEY`. In a hosted install, non-admin users can't point ntfy at private or
loopback addresses unless `PTS_MONITOR_ALLOW_PRIVATE_HOSTS=true`.

## Re-checking removed listings

Many people-search sites list people again a few weeks after removing them. When a broker
confirms a removal (or you mark it removed), the app looks again after
`PTS_REMOVAL_VERIFY_AFTER_DAYS` (45 by default):

1. It opens the listing URLs you gave for that broker. A 404 means it's gone; the page with
   your name on it means it's back.
2. It runs an exact-name web search limited to the broker's site (`site:spokeo.com "Jane Doe"`)
   through the same search engines as the people scan.

If the listing is back, the request reopens with a new reference, is sent again
automatically, and you get a "removed listing came back" alert. If it's still gone, it's
checked again after the same interval. If the check can't tell (search engines blocked),
you get a to-do to look yourself.

Companies with no public listings (marketing and B2B brokers) aren't searched; they are
simply asked again after their `recheck_days` (90 by default), as before.

## Settings

| Variable | Default | Purpose |
|---|---|---|
| `PTS_MONITOR_MAX_PER_USER` | `20` | Scheduled scans each user may keep |
| `PTS_MONITOR_MIN_INTERVAL_DAYS` | `1` | Shortest repeat allowed |
| `PTS_MONITOR_MAX_STARTS_PER_RUN` | `25` | Scheduled scans started per scheduler pass (every 15 minutes) |
| `PTS_MONITOR_ALLOW_PRIVATE_HOSTS` | `false` | Let non-admins use ntfy servers on private addresses |
| `PTS_MONITOR_KEEP_ALERTS_DAYS` | `180` | How long the alert history is kept |
| `PTS_REMOVAL_VERIFY_LISTINGS` | `true` | Check removed listings before asking again |
| `PTS_REMOVAL_VERIFY_AFTER_DAYS` | `45` | Days after a removal before the first check, and between checks |
| `PTS_REMOVAL_MAX_VERIFICATIONS_PER_RUN` | `40` | Listing checks per daily run; the rest wait a day |

## JSON API

With the same sign-in as the web app:

- `GET /monitoring/api/monitors`, `POST /monitoring/api/monitors`
  (`{"scanner", "target", "purpose", "interval_days", "name", "start_now"}`),
  `DELETE /monitoring/api/monitors/{id}`
- `GET /monitoring/api/alerts?unread=true`
- `GET /monitoring/api/channels` (secrets are never returned)
