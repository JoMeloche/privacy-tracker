import pytest
from sqlalchemy import select

from pts.monitoring import diff, notify
from pts.monitoring.models import Alert, NotificationChannel


def result(*findings):
    return {"findings": [dict(category=c, title=t, value=v, severity=s) for c, t, v, s in findings]}


def test_compare_finds_new_and_gone_findings():
    old = result(
        ("account", "GitHub", "https://github.com/jo", "low"),
        ("summary", "Sites", "40", "info"),
        ("breach", "Adobe", "Adobe", "high"),
    )
    new = result(
        ("account", "GitHub", "https://GitHub.com/jo ", "low"),  # same, different case
        ("summary", "Sites", "41", "info"),  # summaries never count
        ("breach", "LinkedIn", "LinkedIn", "high"),
        ("people.listing", "Listing", "https://spokeo.com/x", "medium"),
        ("people.search_link", "Search", "q", "info"),
    )
    c = diff.compare(old, new)
    assert [f["value"] for f in c.added] == ["LinkedIn", "https://spokeo.com/x"]
    assert [f["value"] for f in c.removed] == ["Adobe"]
    assert [f["value"] for f in c.breaches] == ["LinkedIn"]
    assert [f["value"] for f in c.other_added] == ["https://spokeo.com/x"]
    assert not diff.compare(old, old)


def test_describe_caps_the_list():
    items = [{"title": "T", "value": str(i)} for i in range(12)]
    text = diff.describe(items, limit=3)
    assert text.count("\n") == 3 and text.endswith("and 9 more")


async def test_clean_config_checks_each_kind():
    assert await notify.clean_config("email", {"email_to": " Jo@Example.org "}) == {
        "to": "Jo@example.org"
    }
    with pytest.raises(notify.ChannelError):
        await notify.clean_config("email", {"email_to": "not an address"})
    ok = await notify.clean_config(
        "ntfy", {"ntfy_server": "https://ntfy.sh/", "ntfy_topic": "pts-7c3f"}, allow_private=True
    )
    assert ok == {"server": "https://ntfy.sh", "topic": "pts-7c3f"}
    with pytest.raises(notify.ChannelError, match="topic"):
        await notify.clean_config("ntfy", {"ntfy_topic": "a/b"}, allow_private=True)
    with pytest.raises(notify.ChannelError, match="private"):
        await notify.clean_config("ntfy", {"ntfy_server": "http://127.0.0.1", "ntfy_topic": "x"})
    hook = "https://discord.com/api/webhooks/1/abc"
    assert await notify.clean_config("discord", {"webhook_url": hook}) == {"url": hook}
    with pytest.raises(notify.ChannelError):  # a Discord hook can't point anywhere else
        await notify.clean_config("discord", {"webhook_url": "https://evil.example/api/webhooks/"})
    with pytest.raises(notify.ChannelError):
        await notify.clean_config("slack", {"webhook_url": hook})
    slack = "https://hooks.slack.com/services/T/B/x"
    assert await notify.clean_config("slack", {"webhook_url": slack}) == {"url": slack}


def channel(user, kind, config, events=None):
    return NotificationChannel(
        user_id=user.id,
        kind=kind,
        name=kind,
        config_enc=notify.encrypt_config(config),
        events=events or notify.DEFAULT_EVENTS,
    )


async def test_notify_sends_to_channels_that_want_the_event(session, user, hooks):
    session.add_all(
        [
            channel(user, "ntfy", {"server": "https://ntfy.sh", "topic": "t1", "token": "tk"}),
            channel(user, "discord", {"url": "https://discord.com/api/webhooks/1/a"}),
            channel(
                user, "slack", {"url": "https://hooks.slack.com/services/x"}, ["scan.finished"]
            ),
        ]
    )
    await session.commit()
    alert = await notify.notify(
        session, user.id, "breach.new", "1 new data breach é", "- LinkedIn", "https://x/scans/1",
        http=hooks,
    )  # fmt: skip
    assert len(hooks.requests) == 2  # slack only wants scan.finished
    ntfy = next(r for r in hooks.requests if r.url.host == "ntfy.sh")
    assert ntfy.url.path == "/t1" and ntfy.content == b"- LinkedIn"
    assert ntfy.headers["Priority"] == "high" and ntfy.headers["Authorization"] == "Bearer tk"
    assert ntfy.headers["Title"].startswith("=?UTF-8?B?")  # non-latin-1 title encoded
    discord = next(r for r in hooks.requests if r.url.host == "discord.com")
    import json

    body = json.loads(discord.content)
    assert body["embeds"][0]["url"] == "https://x/scans/1"
    assert body["allowed_mentions"] == {"parse": []}
    stored = (await session.scalars(select(Alert))).one()
    assert stored.id == alert.id and {d["channel"] for d in stored.delivered} == {"ntfy", "discord"}


async def test_failing_channel_is_recorded_not_raised(session, user):
    from .conftest import Hooks

    bad = Hooks(status=500)
    session.add(channel(user, "slack", {"url": "https://hooks.slack.com/services/x"}))
    await session.commit()
    alert = await notify.notify(session, user.id, "removal.reply", "Spokeo answered", http=bad)
    assert alert.delivered[0]["ok"] is False and "HTTP 500" in alert.delivered[0]["error"]
    ch = (await session.scalars(select(NotificationChannel))).one()
    assert "HTTP 500" in ch.last_error


def test_merge_groups_notices_per_user_and_event():
    import uuid

    a, b = uuid.uuid4(), uuid.uuid4()
    merged = notify.merge(
        [notify.Notice(a, "removal.task", f"Task {i}") for i in range(3)]
        + [notify.Notice(a, "removal.reply", "One reply"), notify.Notice(b, "removal.task", "x")]
    )
    titles = sorted(n.title for n in merged)
    assert titles == ["3 new to-dos in Data removal", "One reply", "x"]


def test_summary_hides_secrets(user):
    ch = channel(user, "ntfy", {"server": "https://ntfy.sh", "topic": "secret-topic"})
    assert notify.summary(ch) == "ntfy.sh / sec…"
    ch = channel(user, "discord", {"url": "https://discord.com/api/webhooks/1/token"})
    assert notify.summary(ch) == "discord.com"
