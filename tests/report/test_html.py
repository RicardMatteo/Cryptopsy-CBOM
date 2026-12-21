import re
from datetime import timedelta
from html.parser import HTMLParser
from pathlib import Path

import pytest

import cbom.report
from cbom.core.model import AssetKind, undetermined
from cbom.core.store import RunInfo, RunState, RunStatus
from cbom.report.html import render
from cbom.report.model import build_report
from cbom.report.rules import RULES
from helpers.factories import T0, make_observation

HOSTILE = ("<script>alert(1)</script>", '"><img src=x onerror=alert(1)>', "{{ 7*7 }}", "\u202e")
EVIL = "".join(HOSTILE)
SECTIONS = ("synthese", "constats", "post-quantique", "inventaire", "non-verifie", "methode")
STYLESHEET = Path(cbom.report.__file__).parent / "templates" / "report.css"
FONT = re.compile(r"url\(data:font/woff2;base64,[A-Za-z0-9+/=]*\)")
SOURCES = {s.url for rule in RULES for s in rule.sources}


class Page(HTMLParser):
    def __init__(self, html):
        super().__init__(convert_charrefs=True)
        self.tags, self.attributes, self.text, self.styles, self._in_style = [], [], [], [], False
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attributes.extend((tag, name, value) for name, value in attrs)
        self._in_style = tag == "style"

    def handle_endtag(self, tag):
        self._in_style = False

    def handle_data(self, data):
        (self.styles if self._in_style else self.text).append(data)

    def ids(self):
        return {value for _, name, value in self.attributes if name == "id"}


def obs(kind, key, target, determined=True, **attributes):
    return make_observation(kind=kind, key=key, target=target, determined=determined, attributes=attributes)


def report(*observations, state=None, text="scope example.com\n"):
    planned = len({o.target for o in observations})
    return build_report(observations, RunInfo("ab" * 16, T0, text), state or RunState(RunStatus.COMPLETE, planned))


def hostile():
    target = f"tls://{EVIL}.example.com:443"
    expired = (T0 - timedelta(days=1)).isoformat()
    return report(
        obs(AssetKind.CERTIFICATE, "cert:sha256:aa", target, subject=f"CN={EVIL}", common_name=EVIL,
            san_dns=[EVIL], issuer=EVIL, not_after=expired, position="leaf",
            signature_algorithm={"name": EVIL}, public_key={"algorithm": "RSA", "size": 1024, "spki_sha256": EVIL}),
        obs(AssetKind.MAIL_POLICY, "spf:example.com", "dns://example.com", policy="spf", domain="example.com",
            present=True, records=[f"v=spf1 {EVIL}", "v=spf1 line\nbreak"]),
        undetermined(AssetKind.SERVICE, f"service:{target}", target, "test", f"connectivity error: {EVIL}", T0,
                     detail=EVIL),
        text=f"scope example.com\nscope {EVIL}\n")


@pytest.fixture(scope="module")
def page():
    return Page(render(hostile()))


def test_hostile_values_stay_text(page):
    assert not {"script", "img", "iframe", "object", "embed", "svg", "math"} & set(page.tags)
    assert not [a for a in page.attributes if a[1].startswith("on")]
    text = "".join(page.text)
    for value in HOSTILE[:3]:
        assert text.count(value) >= 5              # subject, SAN-named certificate, record, gap, target
    assert "\u202e" not in text and "\\u202e" in text
    assert "49" not in text


def test_hostile_values_never_reach_the_stylesheet(page):
    assert "alert" not in "".join(page.styles) and "u202e" not in "".join(page.styles)
    assert STYLESHEET.read_text().count("{") == STYLESHEET.read_text().count("}")
    assert not re.search(r"\{[{%#]", STYLESHEET.read_text())   # never a template: no value can enter it


def test_records_are_separate_lines_and_a_break_inside_one_stays_visible(page):
    lists = [i for i, tag in enumerate(page.tags) if tag == "li"]
    text = "".join(page.text)
    assert "v=spf1 line\\u000abreak" in text and "\n".join(["v=spf1 line", "break"]) not in text
    assert lists


def external(html):
    """Everything that could load something; a font embedded in the stylesheet is the only exception."""
    page = Page(html)
    styles = FONT.sub("", "".join(page.styles))
    found = [m for m in ("url(", "@import", "src=", "<link", "<script") if m in styles.lower()]
    found += [f"{tag} {name}" for tag, name, _ in page.attributes if name in ("src", "srcset", "action", "data")]
    found += [tag for tag in page.tags if tag in ("link", "script", "iframe", "object", "embed", "img", "form")]
    found += [value for _, name, value in page.attributes
              if name == "href" and not (value.startswith("#") or value in SOURCES)]
    found += [value for _, name, value in page.attributes if name == "style" and not re.fullmatch(r"(--[a-z]+:\d+;?)*",
                                                                                                    value)]
    return found


def test_the_external_resource_check_itself():
    css = "<style>@font-face{src:url(data:font/woff2;base64,AAAA)}</style>"
    assert external(f"<html>{css}</html>") == []
    for bad in ("url(https://x.example/f.woff2)", "url(data:image/png;base64,AA)", "@import 'x.css'"):
        assert external(f"<style>a{{b:{bad}}}</style>")
    assert external('<a href="https://evil.example.com">x</a>') and external('<p style="color:red">x</p>')


@pytest.mark.parametrize("built", [hostile, report])
def test_nothing_external(built):
    html = render(built())
    assert external(html) == []
    assert "url(" not in FONT.sub("", STYLESHEET.read_text())


def test_empty_run_has_every_section_and_says_nothing_is_unverified():
    html = render(report(state=RunState(RunStatus.COMPLETE, 0)))
    page = Page(html)
    assert html.startswith("<!DOCTYPE html>") and '<html lang="fr">' in html
    assert set(SECTIONS) <= page.ids()
    assert "Aucun contrôle n'est resté sans réponse" in "".join(page.text)


def test_every_finding_has_its_anchor(page):
    assert {"constat-cert-expired", "constat-rsa-short"} <= page.ids()


def test_output_is_identical_twice():
    assert render(hostile()) == render(hostile())


def test_zero_findings_with_gaps_shows_the_unverified_count_in_the_summary():
    a = "tls://a.example.com:443"
    html = render(report(undetermined(AssetKind.SERVICE, f"service:{a}", a, "test", "connection timed out", T0)))
    summary = re.search(r'<section[^>]*id="synthese".*?</section>', html, re.DOTALL)[0]
    text = re.sub(r"\s+", " ", "".join(Page(summary).text))
    assert "Aucun constat" in text
    assert "4 contrôles sur 4 n'ont pas pu être vérifiés" in text   # three TLS controls, and DANE without result
    assert "ne signifie pas que tout va bien" in text


def test_place_not_confirmed_says_so():
    dns = "dns://example.com"
    dkim = make_observation(kind=AssetKind.DKIM_KEY, key="dkim:example.com:s1", target=dns, weak=True,
                            attributes={"domain": "example.com", "selector": "s1", "algorithm": "RSA",
                                        "size": 1024, "revoked": False})
    assert "à confirmer" in "".join(Page(render(report(dkim))).text).lower()


def test_template_never_marks_anything_safe():
    template = (STYLESHEET.parent / "report.html.j2").read_text()
    assert "safe" not in template and "Markup" not in template and "autoescape false" not in template


def test_places_are_grouped_by_protocol_and_port_and_odd_targets_stay_whole():
    from cbom.report.html import _services, _short
    targets = ["tls://b.example.com:443", "smtp://mx.example.com:25", "tls://a.example.com:443", "dns://example.com",
               "tls://[2001:db8::1]:8443", "weird"]
    assert _services(targets) == [("TLS, port 443", ["b.example.com", "a.example.com"]),
                                  ("TLS, port 8443", ["[2001:db8::1]"]),
                                  ("SMTP avec STARTTLS, port 25", ["mx.example.com"]), ("DNS", ["example.com"]),
                                  ("Autres cibles", ["weird"])]
    assert [_short(t) for t in ("tls://a:443", "imap://m:993", "dns://d", "tls://nope")] == ["a:443", "m:993 (IMAP)",
                                                                                            "d", "tls://nope"]


def test_the_embedded_typeface_ships_with_its_licence():
    fonts = (STYLESHEET.parent / "fonts.css").read_text()
    assert len(FONT.findall(fonts)) == 2 and not re.search(r"\{[{%#]", fonts)
    assert "SIL Open Font License" in (STYLESHEET.parent / "B612-OFL.txt").read_text()
    html = render(report())
    assert "B612-OFL.txt" in "".join(Page(html).text) and '"B612"' in html


def test_the_unverified_section_is_hatched_only_when_something_is_unverified():
    a = "tls://a.example.com:443"
    clean = render(report(state=RunState(RunStatus.COMPLETE, 0)))
    doubtful = render(report(undetermined(AssetKind.SERVICE, f"service:{a}", a, "test", "connection timed out", T0)))
    assert 'class="section" id="non-verifie"' in clean and 'class="section zone" id="non-verifie"' in doubtful
