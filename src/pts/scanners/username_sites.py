"""Site catalogue for username discovery.

Each site says how to tell "account exists" from "account missing". Public JSON
APIs are preferred over scraping profile pages because they are faster, steadier
and less likely to trip bot protection.

Detection modes
  status      exists on 2xx, missing on 404/410 (other codes are "unknown")
  json_empty  2xx JSON; missing when `json_path` resolves to empty/None/false
  json_key    2xx JSON; missing when `json_path` resolves to something truthy
  text_absent page fetched; missing when any `markers` string is in the body
  text_present page fetched; exists only when any `markers` string is in the body
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Site:
    name: str
    profile_url: str  # human-facing profile URL, "{u}" is replaced with the username
    category: str  # social, developer, gaming, creative, community, ...
    check: str = "status"
    probe_url: str | None = None  # URL actually requested, defaults to profile_url
    json_path: tuple[str | int, ...] = ()
    markers: tuple[str, ...] = ()
    valid: str = r"^[A-Za-z0-9_.-]{1,39}$"  # usernames not matching are skipped
    headers: dict[str, str] = field(default_factory=dict)
    missing_codes: tuple[int, ...] = (404, 410)  # status codes that mean "no such account"
    auth: str | None = None  # "reddit": app-only OAuth (needs PTS_REDDIT_CLIENT_ID/SECRET)
    token_env: str | None = None  # optional env var / option holding an API token (sent as Bearer)

    def url(self, username: str) -> str:
        return self.profile_url.replace("{u}", username)

    def probe(self, username: str) -> str:
        return (self.probe_url or self.profile_url).replace("{u}", username)

    def accepts(self, username: str) -> bool:
        return re.match(self.valid, username) is not None


SITES: tuple[Site, ...] = (
    # --- developer ---
    Site(
        "GitHub",
        "https://github.com/{u}",
        "developer",
        probe_url="https://api.github.com/users/{u}",
        valid=r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$",
        headers={"Accept": "application/vnd.github+json"},
        token_env="GITHUB_TOKEN",
    ),
    Site(
        "GitLab",
        "https://gitlab.com/{u}",
        "developer",
        check="json_empty",
        probe_url="https://gitlab.com/api/v4/users?username={u}",
    ),
    Site(
        "Codeberg",
        "https://codeberg.org/{u}",
        "developer",
        probe_url="https://codeberg.org/api/v1/users/{u}",
    ),
    Site(
        "Bitbucket",
        "https://bitbucket.org/{u}/",
        "developer",
        probe_url="https://api.bitbucket.org/2.0/workspaces/{u}",
    ),
    Site("SourceForge", "https://sourceforge.net/u/{u}/profile", "developer"),
    # npm's user endpoint now needs auth; the search API finds anyone maintaining a package
    Site(
        "npm",
        "https://www.npmjs.com/~{u}",
        "developer",
        check="json_empty",
        json_path=("objects",),
        probe_url="https://registry.npmjs.org/-/v1/search?text=maintainer:{u}&size=1",
        valid=r"^[a-z0-9][a-z0-9._-]{0,213}$",
    ),
    # PyPI is left out: profile pages sit behind a bot challenge and there is no user API.
    Site(
        "RubyGems",
        "https://rubygems.org/profiles/{u}",
        "developer",
        probe_url="https://rubygems.org/api/v1/profiles/{u}.json",
    ),
    Site(
        "crates.io",
        "https://crates.io/users/{u}",
        "developer",
        probe_url="https://crates.io/api/v1/users/{u}",
    ),
    Site(
        "Docker Hub",
        "https://hub.docker.com/u/{u}",
        "developer",
        probe_url="https://hub.docker.com/v2/users/{u}/",
        valid=r"^[a-z0-9]{4,30}$",
    ),
    Site(
        "Hugging Face",
        "https://huggingface.co/{u}",
        "developer",
        probe_url="https://huggingface.co/api/users/{u}/overview",
    ),
    Site(
        "Dev.to",
        "https://dev.to/{u}",
        "developer",
        probe_url="https://dev.to/api/users/by_username?url={u}",
    ),
    Site(
        "Hacker News",
        "https://news.ycombinator.com/user?id={u}",
        "community",
        check="json_key",
        json_path=(),  # API returns literal `null` when missing
        probe_url="https://hacker-news.firebaseio.com/v0/user/{u}.json",
    ),
    Site("Replit", "https://replit.com/@{u}", "developer"),
    Site("Kaggle", "https://www.kaggle.com/{u}", "developer"),
    Site(
        "Keybase",
        "https://keybase.io/{u}",
        "developer",
        check="json_empty",
        json_path=("them", 0),
        probe_url="https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}&fields=basics",
        valid=r"^[A-Za-z0-9_]{2,16}$",
    ),
    # --- social ---
    Site(
        "Reddit",
        "https://www.reddit.com/user/{u}",
        "social",
        # reddit.com answers 403 to unauthenticated scripts; the OAuth API works with a
        # free "script" app (client id + secret). Without them Reddit is skipped.
        probe_url="https://oauth.reddit.com/user/{u}/about",
        auth="reddit",
        valid=r"^[A-Za-z0-9_-]{3,20}$",
    ),
    Site(
        "Mastodon (mastodon.social)",
        "https://mastodon.social/@{u}",
        "social",
        probe_url="https://mastodon.social/api/v1/accounts/lookup?acct={u}",
        valid=r"^[A-Za-z0-9_]{1,30}$",
    ),
    Site(
        "Bluesky",
        "https://bsky.app/profile/{u}.bsky.social",
        "social",
        probe_url="https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={u}.bsky.social",
        missing_codes=(400, 404),  # XRPC answers 400 "Profile not found"
        valid=r"^[A-Za-z0-9-]{3,18}$",
    ),
    Site(
        "Telegram",
        "https://t.me/{u}",
        "social",
        check="text_present",
        markers=("tgme_page_title",),
        valid=r"^[A-Za-z][A-Za-z0-9_]{4,31}$",
    ),
    # Tumblr and Medium RSS feeds: 404 for unknown names, and served to feed readers
    # without the bot protection on their profile pages
    Site(
        "Tumblr",
        "https://{u}.tumblr.com/",
        "social",
        check="text_present",
        markers=("<rss",),
        probe_url="https://{u}.tumblr.com/rss",
        valid=r"^[A-Za-z0-9-]{1,32}$",
        headers={"Accept": "application/rss+xml, application/xml;q=0.9, */*;q=0.1"},
    ),
    Site(
        "Medium",
        "https://medium.com/@{u}",
        "creative",
        check="text_present",
        markers=("<rss",),
        probe_url="https://medium.com/feed/@{u}",
        headers={"Accept": "application/rss+xml, application/xml;q=0.9, */*;q=0.1"},
    ),
    Site(
        "Gravatar",
        "https://gravatar.com/{u}",
        "social",
        probe_url="https://en.gravatar.com/{u}.json",
    ),
    Site("Linktree", "https://linktr.ee/{u}", "social"),
    Site(
        "Wikipedia",
        "https://en.wikipedia.org/wiki/User:{u}",
        "community",
        check="json_key",
        json_path=("query", "users", 0, "missing"),
        probe_url="https://en.wikipedia.org/w/api.php?action=query&list=users&ususers={u}&format=json",
        valid=r"^[^#<>\[\]|{}/@:]{1,85}$",
    ),
    Site("Pastebin", "https://pastebin.com/u/{u}", "community"),
    # --- creative / media ---
    Site("SoundCloud", "https://soundcloud.com/{u}", "creative"),
    Site("Vimeo", "https://vimeo.com/{u}", "creative"),
    Site("Flickr", "https://www.flickr.com/people/{u}", "creative"),
    # Patreon is left out: every request from a script gets a Cloudflare 403.
    Site("itch.io", "https://{u}.itch.io/", "creative", valid=r"^[A-Za-z0-9_-]{1,40}$"),
    # --- gaming ---
    Site(
        "Steam",
        "https://steamcommunity.com/id/{u}",
        "gaming",
        check="text_absent",
        markers=("The specified profile could not be found",),
    ),
    Site(
        "Chess.com",
        "https://www.chess.com/member/{u}",
        "gaming",
        probe_url="https://api.chess.com/pub/player/{u}",
    ),
    Site(
        "Lichess",
        "https://lichess.org/@/{u}",
        "gaming",
        probe_url="https://lichess.org/api/user/{u}",
    ),
    Site(
        "Duolingo",
        "https://www.duolingo.com/profile/{u}",
        "learning",
        check="json_empty",
        json_path=("users",),
        probe_url="https://www.duolingo.com/2017-06-30/users?username={u}&fields=users",
    ),
)
