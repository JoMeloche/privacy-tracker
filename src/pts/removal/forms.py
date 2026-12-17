"""Headless-browser opt-out form submission.

Each broker either lists explicit ``steps`` in the catalog or relies on the
heuristic filler, which matches form inputs to profile fields by their label,
name, id, placeholder and type. Anything the engine can't handle safely (a
captcha, an unknown required field, a multi-step search flow, a bot wall) turns
into a manual task carrying the values the user needs to paste.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from .catalog import Broker, Field_, FormStep, RemovalMethod
from .config import RemovalSettings
from .profile import SubjectProfile

CAPTCHA_SELECTORS = [
    "iframe[src*='recaptcha']",
    "iframe[src*='hcaptcha']",
    "iframe[src*='challenges.cloudflare.com']",
    ".g-recaptcha",
    ".h-captcha",
    ".cf-turnstile",
    "[data-sitekey]",
    "#px-captcha",
]
BOT_WALL_TEXT = re.compile(
    r"verify you are human|are you a robot|checking your browser|access denied|unusual traffic",
    re.I,
)
SUCCESS_TEXT = re.compile(
    r"success|submitted|received your request|check your (e-?mail|inbox)"
    r"|confirmation (e-?mail|link)"
    r"|we have received|request has been|has been removed|opt.?out (is )?complete",
    re.I,
)
# Order matters: more specific patterns first ("email address" is not a street).
FIELD_PATTERNS: list[tuple[Field_, re.Pattern[str]]] = [
    (Field_.email, re.compile(r"e-?mail")),
    (Field_.first_name, re.compile(r"first|given|fname|forename")),
    (Field_.last_name, re.compile(r"last|surname|family|lname")),
    (Field_.dob, re.compile(r"birth|dob|bday")),
    (Field_.phone, re.compile(r"phone|\btel\b|mobile|cell")),
    (Field_.postal_code, re.compile(r"zip|postal|postcode")),
    (Field_.city, re.compile(r"city|town|locality")),
    (Field_.state, re.compile(r"state|province|region")),
    (Field_.country, re.compile(r"country")),
    (Field_.profile_url, re.compile(r"url|link|profile|listing|record")),
    (Field_.street, re.compile(r"street|address|addr")),
    (Field_.full_name, re.compile(r"name")),
]
# Inputs that look like a known field but ask for something else (security
# questions, employer details). Never guess these: they make the task manual.
NOT_OURS = re.compile(
    r"maiden|mother|father|parent|spouse|relative|company|business|employer|organi[sz]ation|user.?name"
    r"|nick|pet|school|card|account|password|security|ssn|social security|license|passport"
    r"|middle|captcha|code",
    re.I,
)
SUBMIT_TEXT = re.compile(r"submit|remove|opt.?out|delete|send|continue|request", re.I)


class FormOutcome(StrEnum):
    submitted = "submitted"
    dry_run = "dry_run"  # filled, not submitted
    manual = "manual"
    failed = "failed"


@dataclass
class FormResult:
    outcome: FormOutcome
    reason: str = ""
    filled: dict[str, str] = field(default_factory=dict)
    confirmed: bool = False  # success text seen after submit
    evidence: list[str] = field(default_factory=list)
    final_url: str | None = None


def classify_input(descriptor: str, input_type: str) -> Field_ | None:
    t = (input_type or "").lower()
    if t == "email":
        return Field_.email
    if t == "tel":
        return Field_.phone
    if t == "url":
        return Field_.profile_url
    if t == "date":
        return Field_.dob
    d = descriptor.lower()
    if NOT_OURS.search(d):
        return None
    for f, pat in FIELD_PATTERNS:
        if pat.search(d):
            return f
    return None


def render_value(template: str | None, values: dict[str, str]) -> str:
    if template is None:
        return ""
    return re.sub(r"\{(\w+)\}", lambda m: values.get(m.group(1), m.group(0)), template)


_DESCRIBE_JS = """
(el) => {
  const parts = [el.name, el.id, el.placeholder, el.getAttribute('aria-label'),
                 el.getAttribute('autocomplete'), el.getAttribute('data-field')];
  if (el.labels) for (const l of el.labels) parts.push(l.innerText);
  const lb = el.getAttribute('aria-labelledby');
  if (lb) for (const id of lb.split(' ')) {
    const n = document.getElementById(id);
    if (n) parts.push(n.innerText);
  }
  const r = el.getBoundingClientRect();
  const st = getComputedStyle(el);
  return {
    descriptor: parts.filter(Boolean).join(' '),
    type: (el.type || el.tagName).toLowerCase(),
    tag: el.tagName.toLowerCase(),
    required: el.required || el.getAttribute('aria-required') === 'true',
    visible: r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none',
    value: el.value || '',
  };
}
"""


class FormEngine:
    def __init__(self, settings: RemovalSettings):
        self.settings = settings

    async def submit(
        self,
        broker: Broker,
        method: RemovalMethod,
        profile: SubjectProfile,
        *,
        dry_run: bool | None = None,
        evidence_prefix: str = "",
    ) -> FormResult:
        from playwright.async_api import Error as PWError
        from playwright.async_api import async_playwright

        dry = self.settings.dry_run if dry_run is None else dry_run
        values = profile.values(broker.id)
        if method.captcha or method.id_verification or method.phone_verification:
            return FormResult(
                FormOutcome.manual, "broker requires a captcha or identity check", values
            )
        missing = profile.missing(method.required_fields, broker.id)
        if missing:
            return FormResult(FormOutcome.manual, "missing: " + ", ".join(missing), values)

        evdir = Path(self.settings.evidence_dir)
        evdir.mkdir(parents=True, exist_ok=True)
        stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%S")
        base = evdir / f"{evidence_prefix}{broker.id}-{stamp}"
        result = FormResult(FormOutcome.failed)

        async with async_playwright() as pw:
            launch: dict[str, Any] = {"headless": self.settings.browser_headless}
            if self.settings.browser_executable:
                launch["executable_path"] = self.settings.browser_executable
            try:
                browser = await pw.chromium.launch(**launch)
            except PWError as e:
                first = e.message.splitlines()[0] if e.message else str(e)
                return FormResult(
                    FormOutcome.manual, f"headless browser unavailable: {first}", values
                )
            try:
                ctx = await browser.new_context(
                    locale="en-US", viewport={"width": 1280, "height": 1600}
                )
                page = await ctx.new_page()
                page.set_default_timeout(self.settings.browser_timeout_ms)
                try:
                    result = await self._run(page, broker, method, values, dry, base)
                except PWError as e:
                    result = FormResult(
                        FormOutcome.manual,
                        f"browser automation failed: {e.message.splitlines()[0]}",
                        values,
                    )
                    try:
                        await page.screenshot(path=f"{base}-error.png", full_page=True)
                        result.evidence.append(f"{base}-error.png")
                    except PWError:
                        pass
                result.final_url = page.url
            finally:
                await browser.close()
        return result

    async def _blocked(self, page) -> str | None:
        for sel in CAPTCHA_SELECTORS:
            if await page.locator(sel).count():
                return "captcha on page"
        text = await page.locator("body").inner_text()
        if BOT_WALL_TEXT.search(text[:5000]):
            return "bot protection page"
        return None

    async def _run(self, page, broker, method, values, dry, base) -> FormResult:
        await page.goto(str(method.url), wait_until="domcontentloaded")
        if reason := await self._blocked(page):
            return FormResult(FormOutcome.manual, reason, values)

        filled: dict[str, str] = {}
        if method.steps:
            await self._run_steps(page, method.steps, values, filled, dry)
        else:
            problem = await self._heuristic_fill(page, method, values, filled)
            if problem:
                return FormResult(
                    FormOutcome.manual,
                    problem,
                    values,
                    evidence=await self._shot(page, base, "filled"),
                )

        if reason := await self._blocked(page):
            return FormResult(FormOutcome.manual, reason, values, filled=filled)

        evidence = await self._shot(page, base, "filled")
        if dry:
            return FormResult(
                FormOutcome.dry_run,
                "dry run: form filled, not submitted",
                filled,
                evidence=evidence,
            )

        if not method.steps:
            button = await self._submit_button(page, method)
            if button is None:
                return FormResult(
                    FormOutcome.manual, "no submit button found", values, evidence=evidence
                )
            await button.click()
        try:
            await page.wait_for_load_state("networkidle", timeout=15_000)
        except Exception:  # noqa: BLE001 - slow pages are fine, we still check the result
            pass
        evidence += await self._shot(page, base, "submitted")
        if reason := await self._blocked(page):
            return FormResult(
                FormOutcome.manual, f"{reason} after submit", values, evidence=evidence
            )
        text = await page.locator("body").inner_text()
        if method.success_text:
            ok = any(s.lower() in text.lower() for s in method.success_text)
        else:
            ok = bool(SUCCESS_TEXT.search(text))
        return FormResult(
            FormOutcome.submitted,
            "" if ok else "no confirmation text seen",
            filled,
            confirmed=ok,
            evidence=evidence,
        )

    async def _shot(self, page, base, label) -> list[str]:
        path = f"{base}-{label}.png"
        await page.screenshot(path=path, full_page=True)
        return [path]

    async def _run_steps(self, page, steps: list[FormStep], values, filled, dry) -> None:
        for step in steps:
            value = render_value(step.value, values)
            t = step.timeout_ms
            match step.action:
                case "goto":
                    await page.goto(value, wait_until="domcontentloaded")
                case "fill":
                    await page.fill(step.selector, value, timeout=t)
                    filled[step.selector] = value
                case "select":
                    await page.select_option(step.selector, value, timeout=t)
                    filled[step.selector] = value
                case "check":
                    await page.check(step.selector, timeout=t)
                case "click":
                    # A click on the final submit is skipped in dry runs.
                    if dry and SUBMIT_TEXT.search(f"{step.selector} {value}"):
                        return
                    await page.click(step.selector, timeout=t)
                case "wait":
                    await page.wait_for_selector(step.selector, timeout=t)
                case "expect_text":
                    await page.get_by_text(value).first.wait_for(timeout=t)

    async def _heuristic_fill(self, page, method: RemovalMethod, values, filled) -> str | None:
        inputs = page.locator("form input, form textarea, form select")
        if not await inputs.count():
            inputs = page.locator("input, textarea, select")
        unknown_required: list[str] = []
        for i in range(await inputs.count()):
            el = inputs.nth(i)
            info = await el.evaluate(_DESCRIBE_JS)
            if not info["visible"] or info["type"] in (
                "hidden",
                "submit",
                "button",
                "image",
                "reset",
                "file",
                "password",
            ):
                if info["type"] == "file" and info["required"]:
                    return "form requires a file upload"
                continue
            if info["type"] in ("checkbox", "radio"):
                # Tick required consent boxes ("I am the person in this record", terms).
                if info["required"] and info["type"] == "checkbox":
                    await el.check()
                continue
            f = classify_input(info["descriptor"], info["type"])
            val = values.get(f.value) if f else None
            if f is Field_.full_name and not val:
                val = values.get("full_name")
            if val is None:
                if info["required"] and not info["value"]:
                    unknown_required.append(info["descriptor"] or info["type"])
                continue
            if info["tag"] == "select":
                if not await _select(el, val):
                    if info["required"]:
                        unknown_required.append(info["descriptor"])
                    continue
            else:
                await el.fill(val)
            filled[f.value] = val
        if unknown_required:
            return "form asks for fields the engine can't fill: " + "; ".join(unknown_required)
        wanted = {f.value for f in method.required_fields}
        if wanted and not (wanted & set(filled)):
            return (
                "could not find the opt-out fields on the page (the flow may need a search first)"
            )
        return None

    async def _submit_button(self, page, method: RemovalMethod):
        if method.submit_selector:
            loc = page.locator(method.submit_selector)
            return loc.first if await loc.count() else None
        for sel in (
            "form button[type=submit]",
            "form input[type=submit]",
            "button[type=submit]",
            "input[type=submit]",
        ):
            loc = page.locator(sel)
            if await loc.count():
                return loc.first
        buttons = page.locator("button, [role=button]")
        for i in range(await buttons.count()):
            b = buttons.nth(i)
            if SUBMIT_TEXT.search(await b.inner_text()):
                return b
        return None


async def _select(el, val: str) -> bool:
    for kw in ({"value": val}, {"label": val}):
        try:
            await el.select_option(**kw, timeout=2_000)
            return True
        except Exception:  # noqa: BLE001
            continue
    return False
