"""Property-based tests for the parsers that read data controlled by the target (TST-03)."""

from __future__ import annotations

import re

from hypothesis import given, settings
from hypothesis import strategies as st
from selectolax.lexbor import LexborHTMLParser

from webprobe.crawler.html import extract_links, sitemap_urls
from webprobe.detectors.cookies import check_set_cookie, parse_set_cookie
from webprobe.detectors.xss import reflection_contexts
from webprobe.models import RequestTemplate, shell_join
from webprobe.redact import MASK, redact_body, redact_text
from webprobe.report.markdown import _cell
from webprobe.sca.versions import SemVer, is_affected
from webprobe.scope import is_local_host

settings.register_profile("ci", max_examples=150, deadline=None)
settings.load_profile("ci")

text = st.text(max_size=300)
semver = st.tuples(*(st.integers(0, 40) for _ in range(3))).map(lambda t: ".".join(map(str, t)))


@given(text)
def test_html_parsers_never_crash(body: str) -> None:
    links, scripts = extract_links(LexborHTMLParser(body), "http://localhost/a/")
    assert all(isinstance(u, str) for u in links | scripts)
    reflection_contexts(body, "alert(1)")
    sitemap_urls(body)


@given(text)
def test_set_cookie_parser_never_crashes(header: str) -> None:
    parse_set_cookie(header)
    check_set_cookie(header, "https://localhost/")


@given(st.text(max_size=80))
def test_any_host_string_is_judged_without_error(host: str) -> None:
    assert is_local_host(host, resolve=lambda _: ["8.8.8.8"]) in (True, False)


@given(semver, semver)
def test_semver_order_matches_tuples(a: str, b: str) -> None:
    def key(v: str) -> tuple[int, ...]:
        return tuple(int(p) for p in v.split("."))

    assert (SemVer(a) < SemVer(b)) == (key(a) < key(b))


@given(semver, semver, semver)
def test_introduced_fixed_range(version: str, low: str, high: str) -> None:
    lo, hi = sorted([low, high], key=lambda v: tuple(int(p) for p in v.split(".")))
    affected = {"ranges": [{"type": "SEMVER", "events": [{"introduced": lo}, {"fixed": hi}]}]}
    expected = SemVer(lo) <= SemVer(version) < SemVer(hi)
    assert is_affected("npm", version, affected) == expected


@given(text)
def test_markdown_cell_has_no_live_markup(value: str) -> None:
    cell = _cell(value)
    assert "\n" not in cell and "<" not in cell
    assert not re.search(r"(?<!\\)[\[\]`|]", cell)


@given(st.lists(st.text(max_size=30), max_size=6))
def test_shell_join_round_trips(args: list[str]) -> None:
    import shlex

    assert shlex.split(shell_join(args)) == args


@given(st.dictionaries(st.sampled_from(["user", "password", "token", "q"]), st.text(max_size=20)))
def test_form_secrets_are_masked(fields: dict[str, str]) -> None:
    from urllib.parse import parse_qsl, urlencode

    body = urlencode(fields)
    masked = dict(parse_qsl(redact_body(body), keep_blank_values=True)) if body else {}
    for name in ("password", "token"):
        if name in fields:
            assert masked[name] == MASK


@given(text)
def test_redaction_is_idempotent(value: str) -> None:
    once = redact_text(value)
    assert redact_text(once) == once


@given(st.text(alphabet="abc=&?/%:#", max_size=60))
def test_request_template_from_any_url(path: str) -> None:
    template = RequestTemplate.from_url("http://localhost/" + path)
    assert template.url.startswith("http://localhost/")
