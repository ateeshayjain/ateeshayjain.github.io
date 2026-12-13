#!/usr/bin/env python3
"""Tests for check_site.py. Each one edits a temporary copy of the real site.

Usage: python3 tests/test_check_site.py
"""
import contextlib
import io
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check_site  # noqa: E402

CHARSET = '<meta charset="utf-8">'
POLICY = f'<meta http-equiv="Content-Security-Policy" content="{check_site.CSP}">'
HEAD = f"{CHARSET}\n  {POLICY}"
REFERRER = '<meta name="referrer" content="strict-origin-when-cross-origin">'
MAIN = '<main id="main">'
AWAY = "https://x.example/"
REFRESH = f'<meta http-equiv="refresh" content="0;url={AWAY}">'


class SiteCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.site = Path(temp.name) / "site"
        shutil.copytree(HERE.parent, self.site,
                        ignore=shutil.ignore_patterns(".git", ".superpowers"))

    def edit(self, old, new, name="index.html"):
        path = self.site / name
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text, f"test is stale: {old!r} is not in {name}")
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def add(self, markup):
        self.edit(MAIN, MAIN + markup)

    def add_css(self, rule):
        with (self.site / "assets/css/site.css").open("a", encoding="utf-8") as sheet:
            sheet.write(f"\n{rule}\n")

    def run_check(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = check_site.main(["--release", "--root", str(self.site)])
        return code, out.getvalue().splitlines()

    def assertRejected(self, *expected):
        """The check fails, and one FAIL line contains every expected part."""
        code, lines = self.run_check()
        self.assertEqual(code, 1, lines)
        self.assertTrue(any(all(part in line for part in expected) for line in lines),
                        f"expected a failure mentioning {expected}, got {lines}")

    def assertAccepted(self):
        code, lines = self.run_check()
        self.assertEqual(code, 0, lines)


class Accepts(SiteCase):
    """Ordinary edits must not be blocked."""

    def test_the_real_site(self):
        self.assertAccepted()

    def test_prose_that_looks_like_an_attribute(self):
        self.add("<p>Plan one = two, style = plain, 3 < 4 > 2</p>")
        self.assertAccepted()

    def test_ordinary_links(self):
        self.add(f'<a href="{AWAY}" rel="noopener">a</a> <a href="mailto:a@example.com">b</a> '
                 '<a href="tel:+911234567890">c</a> <a href="#main">d</a> <a href="/apps/">e</a>')
        self.assertAccepted()

    def test_plain_comment(self):
        self.add("<!-- a note for the next edit -->")
        self.assertAccepted()

    def test_commented_out_block(self):
        self.add(f'<!-- <p class="x">later</p> {REFRESH} <script>x()</script> -->')
        self.assertAccepted()

    def test_more_text_tags(self):
        self.add('<h3 id="x" aria-hidden="true" data-label="y">h</h3><ol start="2"><li><em>e</em></li></ol>'
                 '<p><time datetime="2026-11-29">today</time><br/></p>')
        self.assertAccepted()


class RejectsHiddenPolicy(SiteCase):
    """The policy or referrer tag is in the file but the browser ignores it."""

    def test_commented_out_policy(self):
        self.edit(HEAD, f"<!--\n  {HEAD}\n-->")
        self.assertRejected("check_csp", "index.html", "policy")

    def test_commented_out_referrer(self):
        self.edit(REFERRER, f"<!-- {REFERRER} -->")
        self.assertRejected("check_csp", "index.html", "referrer")

    def test_policy_in_template(self):
        self.edit(HEAD, f"<template>{HEAD}</template>")
        self.assertRejected("check_csp", "<template>")

    def test_referrer_inside_title(self):
        self.edit(REFERRER, "")
        self.edit("<title>", "<title>" + REFERRER)
        self.assertRejected("check_csp", "inside <title>")

    def test_text_before_charset_moves_policy_out_of_head(self):
        self.edit(CHARSET, "hello " + CHARSET)
        self.assertRejected("check_csp", "policy")

    def test_end_tag_before_policy(self):
        self.edit(CHARSET, CHARSET + "</head>")
        self.assertRejected("check_csp", "policy")

    def test_tag_between_charset_and_policy(self):
        self.edit(CHARSET, CHARSET + '<meta name="x" content="y">')
        self.assertRejected("check_csp", "policy")

    def test_weakened_policy(self):
        self.edit("style-src 'self'", "style-src 'self' 'unsafe-inline'")
        self.assertRejected("check_csp", "policy")

    def test_policy_after_another_charset(self):
        self.edit(CHARSET, '<meta charset="iso-8859-1">')
        self.assertRejected("check_csp", "policy")

    def test_self_closed_title_still_opens_a_title(self):
        self.edit(REFERRER, "")
        self.edit("<title>", "<title/>" + REFERRER + "<title>")
        self.assertRejected("check_csp", "inside <title>")

    def test_policy_with_two_content_attributes(self):
        self.edit('content="default-src', 'content="default-src *" content="default-src')
        self.assertRejected("check_csp", "twice")

    def test_second_policy(self):
        self.add('<meta http-equiv="Content-Security-Policy" content="default-src *">')
        self.assertRejected("check_csp", "policy")

    def test_missing_referrer(self):
        self.edit(REFERRER, "")
        self.assertRejected("check_csp", "referrer")

    def test_second_weaker_referrer(self):
        self.edit(REFERRER, REFERRER + '<meta name="Referrer" content="unsafe-url">')
        self.assertRejected("check_csp", "referrer")


class RejectsParserDifferences(SiteCase):
    """Markup that Python and a browser read differently, so a tag could be
    live for one and not the other."""

    def test_comment_end_only_python_accepts(self):
        self.edit(f"{HEAD}\n  {REFERRER}", f"<!-- x -- >{HEAD}\n  {REFERRER}\n-->")
        self.assertRejected("check_markup", "index.html")

    def test_comment_end_only_a_browser_accepts(self):
        self.add(f"<!-- x --!>{REFRESH}<!-- y -->")
        self.assertRejected("check_markup")

    def test_empty_comment(self):
        self.add(f"<!-->{REFRESH}-->")
        self.assertRejected("check_markup")

    def test_short_empty_comment(self):
        self.add(f"<!--->{REFRESH}-->")
        self.assertRejected("check_markup")

    def test_character_references_python_drops(self):
        """A browser keeps these characters, so each one switches a tag off."""
        for old, new in (
            (CHARSET, CHARSET + "&#1;"),
            (CHARSET, CHARSET + "&#xFFFE;"),
            ('Content-Security-Policy"', 'Content-Security-Policy&#1;"'),
            ("default-src", "default-src&#x7f;"),
            ('name="referrer"', 'name="referrer&#64976"'),
        ):
            with self.subTest(new=new):
                self.setUp()
                self.edit(old, new)
                self.assertRejected("check_markup", "character reference")

    def test_marked_section(self):
        self.add(f"<![x>{REFRESH}]>")
        self.assertRejected("check_markup")

    def test_processing_instruction(self):
        self.add(f"<?x >{REFRESH}?>")
        self.assertRejected("check_markup")

    def test_comment_opened_inside_title(self):
        self.edit("</title>", f"<!--</title>{REFRESH}-->")
        self.assertRejected("check_markup")

    def test_attribute_inside_end_tag(self):
        self.add(f"<p></p a='>{REFRESH}'>")
        self.assertRejected("check_markup")

    def test_slash_instead_of_space(self):
        self.add('<a/onclick="x()" href="/apps/">x</a>')
        self.assertRejected("check_markup")

    def test_unquoted_value(self):
        self.add("<a href=data:text/html,x>x</a>")
        self.assertRejected("check_markup")

    def test_tag_inside_attribute_value(self):
        self.add(f"<p title='{REFRESH}'>x</p>")
        self.assertRejected("check_markup")

    def test_unclosed_tag(self):
        self.edit("</body>\n</html>", "</body>\n</html>\n<p class=\"x")
        self.assertRejected("check_markup")


class RejectsContent(SiteCase):
    """Content the policy would block, or that gets around it."""

    def test_meta_refresh(self):
        self.add(REFRESH)
        self.assertRejected("check_csp", "refresh")

    def test_javascript_link(self):
        self.add('<a href="javascript:alert(1)">x</a>')
        self.assertRejected("check_csp", "javascript:")

    def test_disguised_javascript_link(self):
        self.add('<a href=" Java&#9;Script:alert(1)">x</a>')
        self.assertRejected("check_csp", "javascript:")

    def test_data_link_in_single_quotes(self):
        self.add("<a href='data:text/html,x'>x</a>")
        self.assertRejected("check_csp", "data:")

    def test_duplicate_href(self):
        self.add(f'<a href="javascript:alert(1)" href="{AWAY}">x</a>')
        self.assertRejected("check_csp", "twice")

    def test_tags_that_are_not_allowed(self):
        for markup, tag in (
            (f'<iframe src="{AWAY}"></iframe>', "iframe"),
            ('<iframe srcdoc="x"></iframe>', "iframe"),
            (f'<form action="{AWAY}"></form>', "form"),
            (f'<base href="{AWAY}">', "base"),
            (f'<object data="{AWAY}"></object>', "object"),
            (f'<video poster="{AWAY}a.png"></video>', "video"),
            (f'<input type="image" src="{AWAY}a.png">', "input"),
            (f'<svg><image href="{AWAY}a.png"/></svg>', "svg"),
            (f'<track src="{AWAY}a.vtt">', "track"),
            ("<script>x()</script>", "script"),
            ("<style>p{}</style>", "style"),
        ):
            with self.subTest(markup=markup):
                self.setUp()
                self.add(markup)
                self.assertRejected("check_csp", f"<{tag}>")

    def test_attributes_that_are_not_allowed(self):
        for markup, attribute in (
            ('<p style="color:red">x</p>', "style="),
            ('<p onclick="x()">x</p>', "onclick="),
            (f'<a href="/apps/" ping="{AWAY}">x</a>', "ping="),
            (f'<a href="{AWAY}" referrerpolicy="unsafe-url">x</a>', "referrerpolicy="),
            (f'<div background="{AWAY}a.png">x</div>', "background="),
            (f'<link rel="preload" as="image" imagesrcset="{AWAY}a.png 1x">', "imagesrcset="),
        ):
            with self.subTest(markup=markup):
                self.setUp()
                self.add(markup)
                self.assertRejected("check_csp", attribute)

    def test_images_not_on_this_site(self):
        for src in (f"{AWAY}a.png", f" {AWAY}a.png", "\\\\x.example\\a.png",
                    "data:image/png;base64,AA=="):
            with self.subTest(src=src):
                self.setUp()
                self.add(f'<img alt="" src="{src}">')
                self.assertRejected("check_csp", "img")

    def test_remote_image_with_leading_space_is_third_party(self):
        self.add(f'<img alt="" src=" {AWAY}a.png">')
        self.assertRejected("check_no_third_party", "img")

    def test_link_rels_that_are_not_allowed(self):
        for markup in (f'<link rel="preconnect" href="{AWAY}">',
                       '<link rel="manifest" href="/vercel.json">'):
            with self.subTest(markup=markup):
                self.setUp()
                self.edit("</head>", markup + "</head>")
                self.assertRejected("check_csp", "<link rel=")


class RejectsStylesheets(SiteCase):
    def test_data_url(self):
        self.add_css("body { background: url(data:image/png;base64,AA==); }")
        self.assertRejected("check_no_third_party", "site.css", "data:")

    def test_remote_image_set(self):
        self.add_css(f'body {{ background: image-set("{AWAY}a.png" 1x); }}')
        self.assertRejected("check_no_third_party", "site.css", "another host")

    def test_comment_marks_inside_strings_hide_nothing(self):
        self.add_css('.a::before { content: "/*"; } '
                     f'body {{ background: url({AWAY}a.png); }} .a::after {{ content: "*/"; }}')
        self.assertRejected("check_no_third_party", "site.css", "remote url()")

    def test_escapes_that_could_spell_an_address(self):
        for rule in ('body { background: image-set("\\2f\\2fx.example/a.png" 1x); }',
                     '@import "\\2f\\2fx.example/a.css";',
                     'body { background: image-set("dat\\61:image/png;base64,AA==" 1x); }'):
            with self.subTest(rule=rule):
                self.setUp()
                self.add_css(rule)
                self.assertRejected("check_no_third_party", "site.css", "escape")

    def test_comment_may_mention_anything(self):
        self.add_css('/* see https://example.com; never use data: here */')
        self.assertAccepted()


class RejectsNewPages(SiteCase):
    def test_pages_with_other_spellings_of_the_extension(self):
        for name in ("extra.htm", "extra.HTML", "apps/Extra.Htm"):
            with self.subTest(name=name):
                self.setUp()
                (self.site / name).write_text("<!doctype html><p>no policy</p>", encoding="utf-8")
                self.assertRejected("check_csp", name)

    def test_page_in_the_tests_folder_is_published_too(self):
        (self.site / "tests/demo.html").write_text("<!doctype html><p>no policy</p>", encoding="utf-8")
        self.assertRejected("check_csp", "tests/demo.html")

    def test_formats_that_run_scripts_and_cannot_carry_the_policy(self):
        for name in ("assets/x.svg", "apps/x.xhtml", "x.XHT"):
            with self.subTest(name=name):
                self.setUp()
                (self.site / name).write_text("<svg/>", encoding="utf-8")
                self.assertRejected("check_csp", name)


class WebApp(SiteCase):
    """The site can be added to a phone's home screen: every page links the
    manifest and an icon, and the manifest says what a phone needs."""

    MANIFEST_LINK = '<link rel="manifest" href="/manifest.webmanifest">'
    TOUCH_ICON = '<link rel="apple-touch-icon" href="/apple-touch-icon.png">'

    def edit_manifest(self, old, new):
        self.edit(old, new, name="manifest.webmanifest")

    def test_page_without_the_manifest(self):
        self.edit(self.MANIFEST_LINK, "", name="about/index.html")
        self.assertRejected("check_webapp", "about/index.html", "manifest")

    def test_page_with_a_second_manifest(self):
        self.edit(self.MANIFEST_LINK, self.MANIFEST_LINK + self.MANIFEST_LINK)
        self.assertRejected("check_webapp", "index.html", "exactly one")

    def test_manifest_somewhere_else(self):
        self.edit(self.MANIFEST_LINK, '<link rel="manifest" href="/assets/app.webmanifest">')
        self.assertRejected("check_csp", "must point to /manifest.webmanifest")

    def test_page_without_a_home_screen_icon(self):
        self.edit(self.TOUCH_ICON, "", name="apps/sangrah/index.html")
        self.assertRejected("check_webapp", "apps/sangrah/index.html", "apple-touch-icon")

    def test_missing_manifest_file(self):
        (self.site / "manifest.webmanifest").unlink()
        self.assertRejected("check_pages_exist", "manifest.webmanifest")

    def test_manifest_that_is_not_json(self):
        self.edit_manifest('"display": "standalone",', '"display": "standalone"')
        self.assertRejected("check_webapp", "manifest.webmanifest", "not valid JSON")

    def test_manifest_missing_a_field(self):
        for field in ("name", "short_name", "start_url", "scope", "background_color", "theme_color"):
            with self.subTest(field=field):
                self.setUp()
                self.edit_manifest(f'"{field}":', f'"x-{field}":')
                self.assertRejected("check_webapp", f'missing "{field}"')

    def test_manifest_not_standalone(self):
        self.edit_manifest('"display": "standalone"', '"display": "browser"')
        self.assertRejected("check_webapp", "display")

    def test_start_url_on_another_host(self):
        self.edit_manifest('"start_url": "/"', f'"start_url": "{AWAY}"')
        self.assertRejected("check_webapp", "start_url")

    def test_missing_maskable_icon(self):
        self.edit_manifest('"purpose": "maskable"', '"purpose": "any"')
        self.assertRejected("check_webapp", "purpose maskable")

    def test_icon_file_missing(self):
        (self.site / "assets/img/icon/icon-192.png").unlink()
        self.assertRejected("check_webapp", "icon-192.png", "not a file")

    def test_icon_the_wrong_size(self):
        self.edit_manifest('"sizes": "192x192"', '"sizes": "180x180"')
        self.assertRejected("check_webapp", "icon-192.png", "says 180x180")

    def test_header_policy_without_manifest_src(self):
        self.edit(" manifest-src 'self';", "", name="vercel.json")
        self.assertRejected("check_vercel_headers", "manifest-src")


if __name__ == "__main__":
    unittest.main()
