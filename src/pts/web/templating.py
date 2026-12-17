from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.templating import Jinja2Templates

from pts import __version__
from pts.auth.csrf import csrf_token
from pts.config import get_settings

TEMPLATE_DIR = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))


def render(request: Request, name: str, status_code: int = 200, **context: Any):
    context.setdefault("user", None)
    return templates.TemplateResponse(
        request,
        name,
        {
            "settings": get_settings(),
            "csrf": csrf_token(request),
            "version": __version__,
            **context,
        },
        status_code=status_code,
    )
