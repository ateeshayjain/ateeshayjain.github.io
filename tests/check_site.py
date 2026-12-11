#!/usr/bin/env python3
"""Static checks for the personal site. Standard library only.

Usage:
    python3 tests/check_site.py            # everyday checks
    python3 tests/check_site.py --release  # also fail on any TODO(owner)
    python3 tests/check_site.py --root DIR # check another folder (self-tests)
    python3 tests/test_check_site.py       # tests for this script

Exit 0 means every check passed. Each failure prints one line:
    FAIL <check>: <file>: <detail>
"""
from __future__ import annotations

import argparse
import hashlib
import html
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit, unquote

GOOGLE_FILE = "google6bf0be3df5a80368.html"
GOOGLE_SHA256 = "81a13debe7dbf46bf01b06756243905d38dc62c17b2cbf9993f0f492650ca333"

# Strict Content-Security-Policy, set per page with a meta tag (GitHub Pages
# cannot send headers). The site has no scripts, no inline styles and loads
# nothing from other hosts, so everything else stays blocked. manifest-src
# lets the browser read /manifest.webmanifest, so the site can be added to a
# home screen. frame-ancestors is ignored in a meta tag; clickjacking
# protection needs a response header.
CSP = (
    "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; "
    "manifest-src 'self'; base-uri 'none'; form-action 'none'; upgrade-insecure-requests"
)
REFERRER = "strict-origin-when-cross-origin"

REQUIRED_FILES = [
    "index.html",
    "about/index.html",
    "projects/index.html",
    "apps/index.html",
    "apps/tattvam/index.html",
    "apps/aangan/index.html",
    "apps/aangan/accessibility/index.html",
    "apps/tattvam/privacy/index.html",
    "apps/tattvam/terms/index.html",
    "apps/sangrah/index.html",
    "apps/sangrah/privacy/index.html",
    "apps/sangrah/support/index.html",
    "404.html",
    "assets/css/site.css",
    "manifest.webmanifest",
    "apple-touch-icon.png",
    "favicon.ico",
]

# The web app manifest: what a phone needs to add the site to its home screen.
MANIFEST = "manifest.webmanifest"
MANIFEST_HREF = "/" + MANIFEST
MANIFEST_FIELDS = ["name", "short_name", "start_url", "scope", "display",
                   "background_color", "theme_color", "icons"]
# (size, purpose) of the icons the manifest must list.
MANIFEST_ICONS = [("192x192", "any"), ("512x512", "any"), ("512x512", "maskable")]

LEGAL_LINKS = {
    "apps/tattvam/index.html": [
        "/apps/tattvam/privacy/",
        "/apps/tattvam/terms/",
    ],
    "apps/aangan/index.html": [
        "https://ateeshayjain.github.io/aangan-site/",
        "https://ateeshayjain.github.io/aangan-site/terms.html",
    ],
    "apps/sangrah/index.html": [
        "/apps/sangrah/privacy/",
        "/apps/sangrah/support/",
    ],
}

# Pairs of (foreground, background) tokens that must reach WCAG AA 4.5:1.
CONTRAST_PAIRS = [
    ("ink", "bg"),
    ("ink-muted", "bg"),
    ("ink", "surface"),
    ("on-primary", "primary"),
    ("primary", "bg"),  # links are drawn in --primary on the page background
    ("ink-muted", "surface"),  # secondary text inside cards
    ("ink-muted", "surface-alt"),  # secondary text on tinted panels
]

VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
}

# <link rel> values that are metadata only and cause no request at page load.
NON_FETCHING_RELS = {"canonical", "alternate", "me", "author", "license"}
# The rels that load a file, which the policy lets come from this site only.
FETCHING_RELS = {"stylesheet", "preload", "icon", "apple-touch-icon", "manifest"}

# The pages are plain text and pictures, so tags, attributes, link rels and link
# schemes are allowlists: anything not named here fails until someone adds it on
# purpose. That covers what the policy blocks (script, iframe, form, base,
# object) without a list of every way to do it.
TEXT_TAGS = """
    html head title body main header footer nav section article aside div span
    br hr p h1 h2 h3 h4 h5 h6 strong em b i small sup sub code abbr blockquote
    ul li dl dt dd summary figure figcaption table caption colgroup col thead
    tbody tfoot tr
""".split()
# Allowed on every tag, as is any aria-* or data-* attribute.
ANY_TAG_ATTRIBUTES = {"class", "id", "lang", "dir", "title", "tabindex"}
# Every allowed tag, with the attributes it may carry besides those above.
TAGS = {
    **{tag: set() for tag in TEXT_TAGS},
    "meta": {"charset", "name", "content", "property", "media", "http-equiv"},
    "link": {"rel", "href", "as", "type", "crossorigin"},
    "a": {"href", "rel"},
    "img": {"src", "alt", "width", "height", "loading", "decoding"},
    "ol": {"start"},
    "th": {"colspan", "rowspan", "scope"},
    "td": {"colspan", "rowspan"},
    "time": {"datetime"},
    "details": {"open"},
}
LINK_SCHEMES = {"http", "https", "mailto", "tel"}

failures: list[str] = []


def fail(check: str, file: str, detail: str) -> None:
    failures.append(f"FAIL {check}: {file}: {detail}")


# ---------------------------------------------------------------- parsing

class Page(HTMLParser):
    """Collects what the checks need from one HTML file."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.html_lang: str | None = None
        self.title_count = 0
        self.h1_count = 0
        self.metas: list[dict[str, str]] = []
        self.links: list[dict[str, str]] = []  # <link> elements
        self.refs: list[tuple[str, str, str]] = []  # (tag, attr, value)
        self.ids: set[str] = set()
        self.imgs_without_alt = 0
        self.scripts_with_src: list[str] = []
        self.inline_styles: list[str] = []
        self.empty_shots = 0
        self._stack: list[str] = []
        self._shots: list[list] = []  # [stack depth, img count]
        self._in_style = False

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "html" and "lang" in a and a["lang"].strip():
            self.html_lang = a["lang"]
        if tag == "title":
            self.title_count += 1
        if tag == "h1":
            self.h1_count += 1
        if tag == "meta":
            self.metas.append(a)
        if tag == "link":
            self.links.append(a)
        if tag == "style":
            self._in_style = True
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "a" and "name" in a:
            self.ids.add(a["name"])
        for attr in ("href", "src"):
            if attr in a:
                self.refs.append((tag, attr, a[attr]))
        if "srcset" in a:
            for part in a["srcset"].split(","):
                part = part.strip()
                if part:
                    self.refs.append((tag, "srcset", part.split()[0]))
        if "style" in a:
            self.inline_styles.append(a["style"])
        if tag == "script" and a.get("src"):
            self.scripts_with_src.append(a["src"])
        if tag == "img":
            if "alt" not in dict(attrs):
                self.imgs_without_alt += 1
            for s in self._shots:
                s[1] += 1
        if tag in VOID_TAGS:
            return
        self._stack.append(tag)
        if "shots" in a.get("class", "").split():
            self._shots.append([len(self._stack), 0])

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag == "style":
            self._in_style = False
        if tag in VOID_TAGS or tag not in self._stack:
            return
        while self._stack:
            top = self._stack.pop()
            while self._shots and self._shots[-1][0] > len(self._stack):
                if self._shots.pop()[1] == 0:
                    self.empty_shots += 1
            if top == tag:
                break

    def handle_data(self, data):
        if self._in_style:
            self.inline_styles.append(data)

    def close(self):
        super().close()
        while self._shots:
            if self._shots.pop()[1] == 0:
                self.empty_shots += 1


def parse(path: Path) -> Page:
    p = Page()
    p.feed(path.read_text(encoding="utf-8"))
    p.close()
    return p


def is_external(url: str) -> bool:
    s = urlsplit(url)
    return bool(s.scheme) or url.startswith("//")


def browser_url(url: str) -> str:
    """The URL without what a browser skips over: spaces and control
    characters can hide a scheme, and a backslash works as a slash."""
    return re.sub(r"[\x00-\x20]", "", url).replace("\\", "/")


def scheme_of(url: str) -> str:
    m = re.match(r"([a-z][a-z0-9+.-]*):", browser_url(url).lower())
    return m.group(1) if m else ""


def on_this_site(url: str) -> bool:
    return not scheme_of(url) and not browser_url(url).startswith("//")


def is_remote(url: str) -> bool:
    return scheme_of(url) in ("http", "https") or browser_url(url).startswith("//")


# ---------------------------------------------------------------- checks

def check_pages_exist(root: Path) -> None:
    for rel in REQUIRED_FILES:
        if not (root / rel).is_file():
            fail("check_pages_exist", rel, "missing")


def resolve(root: Path, page: Path, url_path: str) -> Path | None:
    """Return the file a relative or root-relative path points to, or None."""
    url_path = unquote(url_path)
    if url_path.startswith("/"):
        target = root / url_path.lstrip("/")
    elif url_path == "":
        return page
    else:
        target = page.parent / url_path
    try:
        target = target.resolve()
        target.relative_to(root.resolve())
    except ValueError:
        return None
    if target.is_file():
        return target
    if target.is_dir() and (target / "index.html").is_file():
        return target / "index.html"
    return None


def check_internal_links(root: Path, pages: dict[Path, Page]) -> None:
    for path, page in pages.items():
        rel = path.relative_to(root).as_posix()
        for tag, attr, value in page.refs:
            value = value.strip()
            if not value or is_external(value):
                continue
            parts = urlsplit(value)
            target = resolve(root, path, parts.path)
            if target is None:
                fail("check_internal_links", rel, f'{tag} {attr}="{value}" does not resolve')
                continue
            if parts.fragment:
                if target.suffix != ".html":
                    continue
                tpage = pages.get(target) or parse(target)
                if parts.fragment not in tpage.ids:
                    fail("check_internal_links", rel, f'{tag} {attr}="{value}": no id "{parts.fragment}"')


CSS_URL = re.compile(r"url\(\s*['\"]?([^'\")]+)['\"]?\s*\)", re.I)


CSS_STRING_OR_COMMENT = re.compile(
    r""" ("(?:\\.|[^"\\\n])*" | '(?:\\.|[^'\\\n])*') | /\*.*?\*/ """, re.S | re.X)


def strip_css_comments(css: str) -> str:
    """Remove comments. A "/*" inside a string does not start one."""
    return CSS_STRING_OR_COMMENT.sub(lambda m: m.group(1) or " ", css)


def check_css_urls(root: Path) -> None:
    """Every local url() in a stylesheet (fonts, images) resolves to a file."""
    for css in site_files(root, "*.css"):
        text = strip_css_comments(css.read_text(encoding="utf-8"))
        for url in CSS_URL.findall(text):
            url = url.strip()
            if is_external(url):
                continue
            target = resolve(root, css, urlsplit(url).path)
            if target is None:
                fail("check_css_urls", css.relative_to(root).as_posix(), f'url("{url}") does not resolve')


PRELOAD_FONTS = ["/assets/fonts/fraunces-latin.woff2", "/assets/fonts/dm-sans-latin.woff2"]


def check_font_preload(root: Path, pages: dict[Path, Page]) -> None:
    """Every page preloads the two latin font files, with crossorigin."""
    for path, page in pages.items():
        rel = path.relative_to(root).as_posix()
        preloads = {
            l.get("href"): l for l in page.links
            if "preload" in l.get("rel", "").lower().split() and l.get("as") == "font"
        }
        for href in PRELOAD_FONTS:
            link = preloads.get(href)
            if link is None:
                fail("check_font_preload", rel, f"no font preload for {href}")
            elif "crossorigin" not in link or link.get("type") != "font/woff2":
                fail("check_font_preload", rel, f"preload {href} needs type=font/woff2 and crossorigin")


def check_legal_links(root: Path, pages: dict[Path, Page]) -> None:
    for rel, urls in LEGAL_LINKS.items():
        path = (root / rel).resolve()
        page = pages.get(path)
        if page is None:
            fail("check_legal_links", rel, "page missing")
            continue
        hrefs = {v for t, a, v in page.refs if t == "a" and a == "href"}
        for url in urls:
            if url not in hrefs:
                fail("check_legal_links", rel, f"no link with href exactly {url}")


def check_head(root: Path, pages: dict[Path, Page]) -> None:
    for path, page in pages.items():
        rel = path.relative_to(root).as_posix()
        if not page.html_lang:
            fail("check_head", rel, "<html> has no lang")
        if page.title_count != 1:
            fail("check_head", rel, f"expected one <title>, found {page.title_count}")
        names = {m.get("name", "").lower(): m for m in page.metas if m.get("name")}
        props = {m.get("property", "").lower(): m for m in page.metas if m.get("property")}
        for n in ("description", "viewport"):
            if not names.get(n, {}).get("content", "").strip():
                fail("check_head", rel, f'missing meta name="{n}"')
        for p in ("og:title", "og:description"):
            if not props.get(p, {}).get("content", "").strip():
                fail("check_head", rel, f'missing meta property="{p}"')
        if page.h1_count != 1:
            fail("check_head", rel, f"expected one <h1>, found {page.h1_count}")


def check_alt(root: Path, pages: dict[Path, Page]) -> None:
    for path, page in pages.items():
        if page.imgs_without_alt:
            fail("check_alt", path.relative_to(root).as_posix(),
                 f"{page.imgs_without_alt} <img> without alt")


CSS_REMOTE_IMPORT = re.compile(r"@import\s+(?:url\()?\s*['\"]?\s*(?:https?:)?//", re.I)
CSS_REMOTE_URL = re.compile(r"url\(\s*['\"]?\s*(?:https?:)?//", re.I)


def css_remote_problems(css: str) -> list[str]:
    css = strip_css_comments(css)  # commented-out rules make no request
    out = []
    if CSS_REMOTE_IMPORT.search(css):
        out.append("remote @import")
    if CSS_REMOTE_URL.search(css):
        out.append("remote url()")
    if re.search(r"\bdata:", css, re.I):
        out.append("a data: URL, which the policy blocks")
    # Addresses can be written without url(), as image-set() allows.
    if not out and re.search(r"https?:|//", css, re.I):
        out.append("an address on another host")
    if "\\" in css:
        out.append("a backslash escape, which can spell an address this check "
                   "cannot see; write the character itself")
    return out


def check_no_third_party(root: Path, pages: dict[Path, Page]) -> None:
    for path, page in pages.items():
        rel = path.relative_to(root).as_posix()
        for src in page.scripts_with_src:
            if is_remote(src):
                fail("check_no_third_party", rel, f"remote script {src}")
        for link in page.links:
            href = link.get("href", "")
            rels = set(link.get("rel", "").lower().split())
            if is_remote(href) and not rels <= NON_FETCHING_RELS:
                fail("check_no_third_party", rel, f"remote <link> {href}")
        for tag, attr, value in page.refs:
            if tag in ("img", "source", "iframe", "video", "audio", "embed") and is_remote(value):
                fail("check_no_third_party", rel, f"remote {tag} {value}")
        for problem in css_remote_problems("\n".join(page.inline_styles)):
            fail("check_no_third_party", rel, f"inline CSS has {problem}")
    for css in sorted(root.rglob("*.css")):
        if ".superpowers" in css.parts:
            continue
        for problem in css_remote_problems(css.read_text(encoding="utf-8")):
            fail("check_no_third_party", css.relative_to(root).as_posix(), problem)


def check_verification_file(root: Path) -> None:
    f = root / GOOGLE_FILE
    if not f.is_file():
        fail("check_verification_file", GOOGLE_FILE, "missing")
        return
    digest = hashlib.sha256(f.read_bytes()).hexdigest()
    if digest != GOOGLE_SHA256:
        fail("check_verification_file", GOOGLE_FILE, f"sha256 changed to {digest}")


def check_no_empty_shots(root: Path, pages: dict[Path, Page]) -> None:
    for path, page in pages.items():
        if page.empty_shots:
            fail("check_no_empty_shots", path.relative_to(root).as_posix(),
                 f"{page.empty_shots} .shots element(s) without an <img>")


# ------------------------------------------------------------ contrast

def _blocks(css: str) -> list[tuple[str, str]]:
    """Top-level (prelude, body) pairs, brace-matched."""
    out, i, n = [], 0, len(css)
    while i < n:
        j = css.find("{", i)
        if j == -1:
            break
        depth, k = 1, j + 1
        while k < n and depth:
            if css[k] == "{":
                depth += 1
            elif css[k] == "}":
                depth -= 1
            k += 1
        out.append((css[i:j].strip(), css[j + 1:k - 1]))
        i = k
    return out


VAR_DECL = re.compile(r"--([\w-]+)\s*:\s*([^;]+);")
THEME_SEL = re.compile(r'\[data-theme\s*=\s*["\']?([\w-]+)["\']?\s*\]')


def parse_theme_tokens(css: str) -> dict[tuple[str, str], dict[str, str]]:
    """Map (theme, mode) -> custom properties declared for it.

    theme is "root" for :root; mode is "light" or "dark".
    """
    css = re.sub(r"/\*.*?\*/", "", css, flags=re.S)
    found: dict[tuple[str, str], dict[str, str]] = {}

    def take(prelude: str, body: str, mode: str) -> None:
        for sel in prelude.split(","):
            sel = sel.strip()
            m = THEME_SEL.search(sel)
            if m:
                key = (m.group(1), mode)
            elif sel == ":root":
                key = ("root", mode)
            else:
                continue
            found.setdefault(key, {}).update(
                {k: v.strip() for k, v in VAR_DECL.findall(body)})

    for prelude, body in _blocks(css):
        if prelude.startswith("@media"):
            if re.search(r"prefers-color-scheme\s*:\s*dark", prelude):
                for p2, b2 in _blocks(body):
                    take(p2, b2, "dark")
            continue
        take(prelude, body, "light")
    return found


def effective_tokens(found, theme: str, mode: str) -> dict[str, str]:
    """Tokens a theme sees, applying the cascade order of the stylesheet."""
    t: dict[str, str] = {}
    t.update(found.get(("root", "light"), {}))
    if mode == "dark":
        t.update(found.get(("root", "dark"), {}))
    if theme != "root":
        t.update(found.get((theme, "light"), {}))
        if mode == "dark":
            t.update(found.get((theme, "dark"), {}))
    return t


def _hex_to_rgb(value: str) -> tuple[float, float, float] | None:
    m = re.fullmatch(r"#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})", value.strip())
    if not m:
        return None
    h = m.group(1)
    if len(h) == 3:
        h = "".join(c * 2 for c in h)
    return tuple(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))


def _luminance(rgb) -> float:
    def lin(c):
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (lin(c) for c in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast_ratio(fg: str, bg: str) -> float | None:
    a, b = _hex_to_rgb(fg), _hex_to_rgb(bg)
    if a is None or b is None:
        return None
    la, lb = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


def resolve_var(tokens: dict[str, str], name: str, depth: int = 0) -> str | None:
    v = tokens.get(name)
    if v is None or depth > 10:
        return None
    m = re.fullmatch(r"var\(\s*--([\w-]+)\s*\)", v)
    return resolve_var(tokens, m.group(1), depth + 1) if m else v


def check_contrast(root: Path) -> None:
    css_path = root / "assets/css/site.css"
    rel = "assets/css/site.css"
    if not css_path.is_file():
        fail("check_contrast", rel, "missing")
        return
    found = parse_theme_tokens(css_path.read_text(encoding="utf-8"))
    if ("root", "light") not in found:
        fail("check_contrast", rel, "no :root token block")
        return
    themes = ["root"] + sorted({t for t, _ in found if t != "root"})
    for theme in themes:
        for mode in ("light", "dark"):
            if mode == "dark" and (theme, "dark") not in found and theme != "root":
                fail("check_contrast", rel, f"[data-theme={theme}] has no dark-mode block")
            tokens = effective_tokens(found, theme, mode)
            for fg, bg in CONTRAST_PAIRS:
                fv, bv = resolve_var(tokens, fg), resolve_var(tokens, bg)
                if fv is None or bv is None:
                    fail("check_contrast", rel, f"{theme}/{mode}: --{fg} or --{bg} undefined")
                    continue
                ratio = contrast_ratio(fv, bv)
                if ratio is None:
                    fail("check_contrast", rel, f"{theme}/{mode}: cannot read {fv} / {bv} as hex")
                elif ratio < 4.5:
                    fail("check_contrast", rel,
                         f"{theme}/{mode}: --{fg} {fv} on --{bg} {bv} is {ratio:.2f}:1, below 4.5")


# ------------------------------------------------------- markup and policy

# check_csp reads pages with Python's parser, which does not split every file
# into tags as a browser does: "<!-- x -- >" ends a comment only for Python and
# "<!-- x --!>" only for a browser, so a tag could be live for one and hidden
# from the other. Rather than copy the browser's rules, pages must keep to
# forms that both read the same way.
_SPACE = r"[ \t\r\n]"
_ATTRIBUTE = (r"""[^\s"'<>/=\x00]+"""
              rf"""(?:{_SPACE}*={_SPACE}*(?:"[^"<]*"|'[^'<]*'))?""")
PLAIN_MARKUP = re.compile(
    r"<!(?i:doctype html)>"
    # A comment may hold tags, but not "--", which could end it early, nor
    # "</title", which ends a title even inside what looks like a comment.
    r"|<!--(?!-?>)(?:(?!--|</(?i:title))[\s\S])*-->"
    rf"|<[a-zA-Z][a-zA-Z0-9]*(?:{_SPACE}+{_ATTRIBUTE})*{_SPACE}*/?>"
    rf"|</[a-zA-Z][a-zA-Z0-9]*{_SPACE}*>"
)
MARKUP_START = re.compile(r"<(?=[a-zA-Z!?/])")  # any other "<" is just text
NUMERIC_REFERENCE = re.compile(r"&#(?:[xX][0-9a-fA-F]+|[0-9]+);?")


def check_markup(root: Path, files: list[Path]) -> None:
    for f in files:
        text = f.read_text(encoding="utf-8-sig")
        # Python turns references to control characters and noncharacters into
        # nothing, and a browser keeps them: "&#1;" before the policy ends <head>.
        for ref in NUMERIC_REFERENCE.finditer(text):
            if not html.unescape(ref.group()):
                line = text.count("\n", 0, ref.start()) + 1
                fail("check_markup", f.relative_to(root).as_posix(),
                     f"line {line}: character reference {ref.group()} is kept by a browser "
                     "and dropped by this check")
        end = 0
        for start in MARKUP_START.finditer(text):
            if start.start() < end:
                continue  # inside the tag or comment just read
            token = PLAIN_MARKUP.match(text, start.start())
            if token:
                end = token.end()
                continue
            line = text.count("\n", 0, start.start()) + 1
            snippet = " ".join(text[start.start():start.start() + 40].split())
            fail("check_markup", f.relative_to(root).as_posix(),
                 f"line {line}: write tags with quoted values and no < inside, and "
                 f"comments without -- inside: {snippet}")
            break


class PolicyPage(HTMLParser):
    """Reads one page's tags with a parser, so nothing in a comment counts."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.problems: list[str] = []
        self.tags: list[tuple[str, dict[str, str]]] = []
        self.referrers: list[str] = []
        self.policies = 0
        self.early_content = False  # text or an end tag before the 4th tag
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        names = [name for name, _ in attrs]
        for name in sorted({n for n in names if names.count(n) > 1}):
            self.problems.append(f"{name}= appears twice on <{tag}>; a browser reads only the first")
        values: dict[str, str] = {}
        for name, value in attrs:
            values.setdefault(name, value or "")
        self.tags.append((tag, values))
        if self._in_title:
            self.problems.append(f"<{tag}> inside <title>: a browser reads it as text")
        if tag == "title":
            self._in_title = True

        if tag in ("script", "style"):
            self.problems.append(f"<{tag}> is blocked by the policy")
        elif tag not in TAGS:
            self.problems.append(f"<{tag}> is not allowed (see TAGS in this script)")
        if tag not in TAGS:
            return
        for name in values:
            if name == "style" or name.startswith("on"):
                self.problems.append(f"inline {name}= on <{tag}> is blocked by the policy")
            elif not (name in TAGS[tag] | ANY_TAG_ATTRIBUTES
                      or name.startswith(("aria-", "data-"))):
                self.problems.append(f"{name}= is not allowed on <{tag}> (see TAGS in this script)")

        if tag == "meta":
            self._meta(values)
        elif tag == "link":
            self._link(values)
        elif tag == "a":
            scheme = scheme_of(values.get("href", ""))
            if scheme and scheme not in LINK_SCHEMES:
                self.problems.append(f"{scheme}: links are not allowed")
        elif tag == "img" and not on_this_site(values.get("src", "")):
            self.problems.append(f'<img src="{values.get("src")}"> must be a file on this site')

    def handle_startendtag(self, tag, attrs):
        # A browser ignores the slash, so "<title/>" opens a title.
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if len(self.tags) < 4:
            self.early_content = True
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        # Text ends <head> early, and a policy outside <head> is ignored.
        if len(self.tags) < 4 and data.strip(" \t\r\n\f"):
            self.early_content = True

    def _meta(self, values):
        equiv = values.get("http-equiv")
        if equiv is not None:
            if equiv.lower() == "content-security-policy":
                self.policies += 1
            else:
                # The policy does not stop a refresh sending the reader away.
                self.problems.append(f'<meta http-equiv="{equiv}"> is not allowed')
        if values.get("name", "").lower() == "referrer":
            self.referrers.append(values.get("content", ""))

    def _link(self, values):
        rels = set(values.get("rel", "").lower().split())
        if not rels or not rels <= FETCHING_RELS | NON_FETCHING_RELS:
            self.problems.append(f'<link rel="{values.get("rel", "")}"> is not allowed')
        elif rels & FETCHING_RELS and not on_this_site(values.get("href", "")):
            self.problems.append(f'<link href="{values.get("href")}"> must be a file on this site')
        elif "manifest" in rels and values.get("href") != MANIFEST_HREF:
            self.problems.append(f'<link rel="manifest" href="{values.get("href")}"> '
                                 f'must point to {MANIFEST_HREF}')

    def has_policy_first(self) -> bool:
        """<meta charset>, then the policy, so that it governs all that follows."""
        if self.early_content or [t for t, _ in self.tags[:4]] != ["html", "head", "meta", "meta"]:
            return False
        charset, policy = self.tags[2][1], self.tags[3][1]
        return (charset.get("charset", "").lower() == "utf-8"
                and set(policy) == {"http-equiv", "content"}
                and policy["http-equiv"].lower() == "content-security-policy"
                and policy["content"] == CSP
                and self.policies == 1)


def check_csp(root: Path, files: list[Path]) -> None:
    """Every page carries the strict CSP right after <meta charset> and one
    strict referrer policy, and has nothing the CSP would block or cannot stop."""
    for f in site_files(root, "*"):
        if f.suffix.lower() in (".svg", ".xhtml", ".xht"):
            fail("check_csp", f.relative_to(root).as_posix(),
                 "SVG and XHTML files can run scripts when opened, and this check cannot read them")
    for f in files:
        rel = f.relative_to(root).as_posix()
        page = PolicyPage()
        page.feed(f.read_text(encoding="utf-8-sig"))
        page.close()
        if not page.has_policy_first():
            page.problems.append("the tag after <meta charset> must be the strict policy, and the only one")
        if page.referrers != [REFERRER]:
            page.problems.append(f"needs exactly one referrer meta tag, set to {REFERRER}")
        for problem in page.problems:
            fail("check_csp", rel, problem)


REQUIRED_HEADERS = {
    "Content-Security-Policy": ["default-src 'none'", "script-src 'none'", "object-src 'none'",
                                "base-uri 'none'", "frame-ancestors 'self'", "form-action 'none'",
                                "manifest-src 'self'"],
    "Strict-Transport-Security": ["max-age="],
    "X-Content-Type-Options": ["nosniff"],
    "X-Frame-Options": ["SAMEORIGIN"],
    "Referrer-Policy": ["strict-origin-when-cross-origin"],
    "Permissions-Policy": ["camera=()", "microphone=()", "geolocation=()"],
}


def check_vercel_headers(root: Path) -> None:
    """vercel.json sends the security headers on every path, with no unsafe CSP."""
    import json
    cfg = root / "vercel.json"
    if not cfg.exists():
        fail("check_vercel_headers", "vercel.json", "missing")
        return
    data = json.loads(cfg.read_text(encoding="utf-8"))
    rules = data.get("headers", [])
    sources = [h.get("source", "") for h in rules]
    # Every path must be covered: one site-wide rule (optionally excluding the
    # proxied legal folders), plus a rule for each folder it excludes.
    if not any(src.startswith("/(") or src.startswith("/((?!") for src in sources):
        fail("check_vercel_headers", "vercel.json", "no site-wide header rule")
    for src in sources:
        for excluded in re.findall(r"\(\?!([a-z0-9-]+)/\)", src):
            if f"/{excluded}/(.*)" not in sources:
                fail("check_vercel_headers", "vercel.json", f"/{excluded}/ is excluded but has no header rule of its own")
    for rule in rules:
        src = rule.get("source", "")
        got = {h["key"]: h["value"] for h in rule.get("headers", [])}
        for key, needles in REQUIRED_HEADERS.items():
            if key not in got:
                fail("check_vercel_headers", "vercel.json", f"{src}: missing header {key}")
                continue
            for n in needles:
                if n not in got[key]:
                    fail("check_vercel_headers", "vercel.json", f"{src}: {key} lacks {n}")
        csp = got.get("Content-Security-Policy", "")
        for bad in ("'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'", " * ", "data:", "http:"):
            if bad in csp:
                fail("check_vercel_headers", "vercel.json", f"{src}: CSP contains {bad.strip()}")
        # No hashes or extra sources: every page here, the proxied legal pages
        # included, keeps its styles in a file on this site.
        if "style-src 'self'" not in [d.strip() for d in csp.split(";")]:
            fail("check_vercel_headers", "vercel.json", f"{src}: style-src must be exactly 'self'")


# ---------------------------------------------------------------- web app

def png_size(path: Path) -> tuple[int, int] | None:
    """Width and height from a PNG header, or None if it is not a PNG."""
    import struct
    head = path.read_bytes()[:24]
    if len(head) < 24 or head[:8] != b"\x89PNG\r\n\x1a\n" or head[12:16] != b"IHDR":
        return None
    return struct.unpack(">II", head[16:24])


def check_webapp(root: Path, pages: dict[Path, Page]) -> None:
    """Every page links the manifest and a home-screen icon, and the manifest
    is valid JSON with the fields and icons a phone needs to install the site."""
    import json
    for path, page in pages.items():
        rel = path.relative_to(root).as_posix()
        rels = [set(l.get("rel", "").lower().split()) for l in page.links]
        manifests = [l for l, r in zip(page.links, rels) if "manifest" in r]
        if [l.get("href") for l in manifests] != [MANIFEST_HREF]:
            fail("check_webapp", rel, f'needs exactly one <link rel="manifest" href="{MANIFEST_HREF}">')
        if not any("apple-touch-icon" in r for r in rels):
            fail("check_webapp", rel, 'no <link rel="apple-touch-icon">')
    f = root / MANIFEST
    if not f.is_file():
        return  # check_pages_exist reports it
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
    except (ValueError, UnicodeDecodeError) as e:
        fail("check_webapp", MANIFEST, f"not valid JSON: {e}")
        return
    if not isinstance(data, dict):
        fail("check_webapp", MANIFEST, "not a JSON object")
        return
    for field in MANIFEST_FIELDS:
        if not data.get(field):
            fail("check_webapp", MANIFEST, f'missing "{field}"')
    if data.get("display") and data["display"] != "standalone":
        fail("check_webapp", MANIFEST, f'display is "{data["display"]}", expected "standalone"')
    for field in ("start_url", "scope"):
        value = data.get(field)
        if isinstance(value, str) and value and not (on_this_site(value) and value.startswith("/")):
            fail("check_webapp", MANIFEST, f'{field} "{value}" must be a path on this site')
    icons = data.get("icons") if isinstance(data.get("icons"), list) else []
    listed = set()
    for icon in icons:
        if not isinstance(icon, dict):
            fail("check_webapp", MANIFEST, "an icon is not a JSON object")
            continue
        src, sizes = icon.get("src", ""), icon.get("sizes", "")
        target = resolve(root, f, urlsplit(src).path) if on_this_site(src) and src else None
        if target is None:
            fail("check_webapp", MANIFEST, f'icon "{src}" is not a file on this site')
            continue
        size = png_size(target)
        if size is None:
            fail("check_webapp", MANIFEST, f'icon "{src}" is not a PNG')
        elif f"{size[0]}x{size[1]}" != sizes:
            fail("check_webapp", MANIFEST, f'icon "{src}" is {size[0]}x{size[1]}, but says {sizes}')
        for purpose in str(icon.get("purpose", "any")).split():
            listed.add((sizes, purpose))
    for sizes, purpose in MANIFEST_ICONS:
        if (sizes, purpose) not in listed:
            fail("check_webapp", MANIFEST, f"no {sizes} icon with purpose {purpose}")


# ---------------------------------------------------------------- release

def check_todos(root: Path, files: list[Path]) -> None:
    for f in files:
        text = f.read_text(encoding="utf-8")
        count = text.count("TODO(owner)")
        if count:
            fail("check_todos", f.relative_to(root).as_posix(), f"{count} TODO(owner) left")


# ---------------------------------------------------------------- main

def site_files(root: Path, pattern: str) -> list[Path]:
    out = []
    for f in sorted(root.rglob(pattern)):
        rel = f.relative_to(root)
        if rel.parts[0] in (".git", ".superpowers"):  # not published
            continue
        if rel.as_posix() == GOOGLE_FILE:
            continue
        out.append(f.resolve())
    return out


def page_files(root: Path) -> list[Path]:
    """Every page, however its extension is spelled."""
    return [f for f in site_files(root, "*")
            if f.suffix.lower() in (".html", ".htm") and f.is_file()]


def report(page_count: int, release: bool) -> int:
    for line in failures:
        print(line)
    if failures:
        print(f"{len(failures)} failure(s) in {page_count} page(s)")
        return 1
    print(f"OK: {page_count} page(s) checked" + (" (release)" if release else ""))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--release", action="store_true", help="also fail on any TODO(owner)")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    failures.clear()

    html_files = page_files(root)
    check_markup(root, html_files)
    if failures:  # the other checks cannot trust how they would read these pages
        return report(len(html_files), args.release)
    pages = {f: parse(f) for f in html_files}

    check_pages_exist(root)
    check_internal_links(root, pages)
    check_css_urls(root)
    check_font_preload(root, pages)
    check_legal_links(root, pages)
    check_head(root, pages)
    check_alt(root, pages)
    check_no_third_party(root, pages)
    check_verification_file(root)
    check_no_empty_shots(root, pages)
    check_contrast(root)
    check_csp(root, html_files)
    check_vercel_headers(root)
    check_webapp(root, pages)
    if args.release:
        check_todos(root, html_files + site_files(root, "*.css"))
    return report(len(html_files), args.release)


if __name__ == "__main__":
    sys.exit(main())
