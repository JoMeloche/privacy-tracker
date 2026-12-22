"""Second-factor checks shared by the login page and the account page."""

from pts.account.models import UserTotp
from pts.auth import totp


def check_second_factor(second: UserTotp, code: str) -> str | None:
    """Check an authenticator code or a recovery code. Returns "totp", "recovery" or None.

    Updates ``second`` (the last used step, or the spent recovery code); the caller commits.
    """
    code = (code or "").strip()
    secret = totp.decrypt(second.secret)
    if secret and sum(ch.isdigit() for ch in code) == totp.DIGITS and len(code) <= 8:
        step = totp.verify(secret, code, second.last_step)
        if step is None:
            return None
        second.last_step = step
        return "totp"
    hashed = totp.hash_code(code)
    if code and hashed in (second.recovery_codes or []):
        second.recovery_codes = [h for h in second.recovery_codes if h != hashed]
        return "recovery"
    return None
