import email
from email.policy import default

import pytest

from pts.removal.mailer import OutboxMailer, OutgoingEmail, SmtpMailer, make_mailer
from pts.removal.replies import IncomingEmail, ReplyKind, classify, extract_links, parse_email


async def test_smtp_mailer_sends_to_local_sink(settings, smtp_sink):
    sink, port = smtp_sink
    s = settings.model_copy(
        update={"dry_run": False, "smtp_port": port, "smtp_security": "none", "from_name": "Jane"}
    )
    sent = await SmtpMailer(s).send(
        OutgoingEmail(
            to="privacy@broker.example",
            subject="Hi [Ref PTS-0000000000]",
            body="Delete me",
            in_reply_to="<a@b>",
            references=["<a@b>"],
        )
    )
    assert not sent.dry_run and sent.message_id.endswith("@example.org>")
    rcpts, raw = sink.messages[0]
    assert rcpts == ["privacy@broker.example", "me@example.org"]  # bcc to self
    msg = email.message_from_bytes(raw, policy=default)
    assert msg["In-Reply-To"] == "<a@b>" and msg["From"] == "Jane <me@example.org>"


async def test_dry_run_uses_outbox(settings):
    m = make_mailer(settings)
    assert isinstance(m, OutboxMailer)
    sent = await m.send(OutgoingEmail(to="x@y.org", subject="s", body="b"))
    assert sent.dry_run and len(m.outbox) == 1


def mail(text, subject="Re: request", frm="privacy@spokeo.com"):
    return IncomingEmail(message_id="<1@x>", from_addr=frm, subject=subject, text=text)


@pytest.mark.parametrize(
    "text,kind",
    [
        (
            "Please click the link below to confirm your opt-out request: https://www.spokeo.com/c/abc",
            ReplyKind.confirm_link,
        ),
        ("Your information has been removed from our site.", ReplyKind.completed),
        ("Your opt-out request has been completed.", ReplyKind.completed),
        ("We were unable to locate any records matching your information.", ReplyKind.no_record),
        ("We do not have any personal information about you.", ReplyKind.no_record),
        ("Your request has been denied.", ReplyKind.rejected),
        (
            "We could not find any records. Please provide your street address.",
            ReplyKind.needs_info,
        ),
        (
            "To verify your identity please provide a copy of a government-issued ID.",
            ReplyKind.needs_info,
        ),
        ("Please use our online form at https://x.example/optout", ReplyKind.use_form),
        # phrases learned by f*ck_data_brokers
        ("You should submit your request using our webforms.", ReplyKind.use_form),
        ("Replies to this automated message are not reviewed.", ReplyKind.acknowledged),
        ("Thank you for contacting us. Your ticket number is 12345.", ReplyKind.acknowledged),
        ("Hello", ReplyKind.unknown),
    ],
)
def test_classify(text, kind):
    assert classify(mail(text)) is kind


def test_classify_bounces():
    assert classify(mail("x", subject="Undeliverable: Erasure", frm="a@b.org")) is ReplyKind.bounced
    assert classify(mail("550 no such user", frm="mailer-daemon@mx.example")) is ReplyKind.bounced


def test_classify_ignores_quoted_original():
    text = "Thanks, we received your request.\n\n> I request that you delete... has been removed"
    assert classify(mail(text)) is ReplyKind.acknowledged


def test_confirm_without_link_is_not_confirm_link():
    assert (
        classify(mail("Click the button below to confirm your request."))
        is not ReplyKind.confirm_link
    )


def test_parse_html_email_and_links(catalog):
    raw = (
        b"From: Spokeo <privacy@spokeo.com>\r\nTo: me@example.org\r\n"
        b"Subject: Confirm [Ref PTS-ABCDEF0123]\r\n"
        b"Message-ID: <r1@spokeo.com>\r\nIn-Reply-To: <m1@example.org>\r\n"
        b"Date: Thu, 01 Jan 2026 10:00:00 +0000\r\n"
        b"MIME-Version: 1.0\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
        b"<p>Click the link below to confirm your removal.</p>"
        b"<a href='https://evil.example/confirm'>x</a><a href='https://www.spokeo.com/optout/confirm?t=9'>Confirm</a>"
    )
    m = parse_email(raw)
    assert m.refs == ["PTS-ABCDEF0123"] and m.in_reply_to == ["<m1@example.org>"]
    assert classify(m) is ReplyKind.confirm_link
    assert extract_links(m, catalog.get("spokeo").owns_url) == [
        "https://www.spokeo.com/optout/confirm?t=9"
    ]
