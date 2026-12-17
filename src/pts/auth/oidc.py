"""OpenID Connect sign-in (built and tested for Authentik, works with any OIDC provider)."""

from authlib.integrations.starlette_client import OAuth

from pts.config import Settings

oauth = OAuth()
_registered = False


def setup_oidc(settings: Settings) -> None:
    global _registered
    if not settings.oidc_enabled or _registered:
        return
    issuer = settings.oidc_issuer.rstrip("/") + "/"
    oauth.register(
        name="oidc",
        client_id=settings.oidc_client_id,
        client_secret=settings.oidc_client_secret,
        server_metadata_url=issuer + ".well-known/openid-configuration",
        client_kwargs={"scope": settings.oidc_scopes, "code_challenge_method": "S256"},
    )
    _registered = True


def groups_from_claims(claims: dict) -> list[str]:
    groups = claims.get("groups") or []
    if isinstance(groups, str):
        groups = [groups]
    return [str(g) for g in groups]
