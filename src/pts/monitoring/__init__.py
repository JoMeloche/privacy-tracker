"""Ongoing monitoring: scheduled re-scans that alert on changes, and notifications.

- ``models``: scheduled scans (Monitor), notification channels and the alert history.
- ``diff``: what changed between two results of the same scan.
- ``notify``: turns events into alerts and sends them by email, ntfy, Discord or Slack.
- ``service``: starts due scheduled scans and reacts when any scan finishes.
- ``pages``: the Monitoring page and its JSON API, mounted at /monitoring.
"""
