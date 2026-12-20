import datetime as dt

import pytest
from pydantic import ValidationError

from pts.removal.catalog import Catalog, Field_, Law, MethodType, RemovalMethod
from pts.removal.letters import choose_law, render_followup, render_request
from pts.removal.profile import Address, ProfileCipher, SubjectProfile, generate_key


def test_builtin_catalog_is_valid(catalog):
    assert len(catalog.brokers) >= 25
    for b in catalog.brokers:
        assert b.methods, b.id
        assert b.domains, b.id
        for m in b.methods:
            if m.type is MethodType.email:
                assert "@" in m.email
    assert catalog.get("spokeo").owns_url("https://www.spokeo.com/optout/confirm?t=1")
    assert not catalog.get("spokeo").owns_url("https://spokeo.com.evil.example/x")


def test_method_validation():
    with pytest.raises(ValidationError):
        RemovalMethod(type="email")
    with pytest.raises(ValidationError):
        RemovalMethod(type="web_form")
    assert not RemovalMethod(type="web_form", url="https://x.example", captcha=True).automatable


def test_duplicate_ids_rejected(catalog):
    b = catalog.brokers[0]
    with pytest.raises(ValidationError):
        Catalog(brokers=[b, b])


def test_applicable_laws():
    def p(**addr):
        return SubjectProfile(
            first_name="A", last_name="B", emails=["a@b.org"], addresses=[Address(**addr)]
        )

    assert p(state="CA").applicable_laws()[0] is Law.ccpa
    assert p(state="TX").applicable_laws()[0] is Law.us_state
    assert p(state="FL").applicable_laws() == [Law.generic]
    assert p(country="DE").applicable_laws()[0] is Law.gdpr
    assert p(country="CA", state="QC").applicable_laws()[0] is Law.pipeda  # Canada, not California


def test_profile_cipher_roundtrip(profile):
    c = ProfileCipher(generate_key())
    blob = c.dump(profile)
    assert blob.startswith("fernet:") and "Jane" not in blob
    assert c.load(blob) == profile
    with pytest.raises(ValueError):
        ProfileCipher(generate_key()).load(blob)
    with pytest.raises(ValueError):
        ProfileCipher(None).load(blob)
    assert ProfileCipher(None).load(ProfileCipher(None).dump(profile)) == profile


def test_missing_fields(profile):
    assert profile.missing([Field_.profile_url], "radaris") == [Field_.profile_url]
    assert profile.missing([Field_.profile_url], "spokeo") == []


def test_ccpa_letter_shares_only_required_fields(catalog, profile):
    b = catalog.get("intelius")
    m = b.methods[0]
    letter = render_request(b, m, profile, ref="PTS-0123456789")
    assert letter.law == "ccpa"
    assert letter.subject.endswith("[Ref PTS-0123456789]")
    assert "1798.105" in letter.body and "Jane Doe" in letter.body and "Los Angeles" in letter.body
    assert "1990" not in letter.body  # DOB not required by this broker
    assert "1 Main St" not in letter.body
    assert "555" not in letter.body


def test_gdpr_letter_and_followup(catalog, profile):
    eu = profile.model_copy(
        update={"addresses": [Address(city="Berlin", postal_code="10115", country="DE")]}
    )
    b = catalog.get("acxiom")
    m = b.methods[1]
    assert choose_law(m, eu) == "gdpr"
    letter = render_request(b, m, eu)
    assert "Article 17" in letter.body and "Article 12(3)" in letter.body
    assert "European Union" in letter.body and letter.subject.startswith("GDPR Article 17")
    f = render_followup(b, eu, "gdpr", letter.ref, dt.date(2026, 1, 1), letter.body)
    assert (
        letter.ref in f.subject and "2026-01-31" in f.body and "data protection authority" in f.body
    )
    assert "Article 17" in f.body  # original quoted


def test_law_falls_back_to_generic_when_broker_route_does_not_accept_it(catalog, profile):
    m = RemovalMethod(type="email", email="x@y.org", laws=[Law.gdpr])
    assert choose_law(m, profile) == "policy"
    letter = render_request(catalog.get("intelius"), m, profile)
    assert letter.law == "policy" and "privacy policy" in letter.body


def test_place_law_for_many_jurisdictions(catalog, profile):
    from pts.removal import fdb

    def at(country, state=None):
        return profile.model_copy(
            update={"addresses": [Address(city="X", state=state, country=country)]}
        )

    assert fdb.law_for(fdb.place_of(at("US", "VA"))) == "vcdpa"
    assert fdb.law_for(fdb.place_of(at("US", "FL"))) == "us_other"
    assert fdb.law_for(fdb.place_of(at("CA", "QC"))) == "quebec"
    assert fdb.law_for(fdb.place_of(at("GB"))) == "uk_gdpr"
    assert fdb.law_for(fdb.place_of(at("BR"))) == "lgpd"
    assert fdb.law_for(fdb.place_of(at("ZZ"))) == "policy"
    m = RemovalMethod(type="email", email="x@y.org", laws=list(Law))
    letter = render_request(catalog.get("intelius"), m, at("US", "VA"))
    assert "59.1-577" in letter.body and "Virginia" in letter.subject


def test_platform_and_telecom_letters_limit_the_request(profile):
    from pts.removal.catalog import Broker

    m = RemovalMethod(type="email", email="privacy@app.example", laws=list(Law))
    app = Broker(id="fdb-app-x", name="App X", url="https://app.example", category="platform",
                 methods=[m])  # fmt: skip
    tel = app.model_copy(update={"id": "fdb-tel-x", "category": "telecom"})
    assert "not asking you to close it" in render_request(app, m, profile).body
    assert "call records" in render_request(tel, m, profile).body
