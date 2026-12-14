#!/usr/bin/env python3
"""Stages the website's pages from the repository's own Markdown.

docs/ stays the one source: it is written for GitHub, and this copies it to
site/.build/docs with what only GitHub understands turned into what the site does:

- a link out of docs/, as ../README.md or ../tools/release.sh, goes to the site's
  page of it when it has one, and to the file on GitHub when it has not;
- a link to a page of docs/ on GitHub, as the Home Assistant app's page has, goes
  to the site's page;
- <picture> with a dark source becomes two images, one per color scheme of the
  site, which has its own switch, apart from the system's;
- GitHub's alerts, > [!NOTE], become admonitions.

The pages are docs/ as they are, docs/README.md as documentation.md, a folder's README.md as
its index.md, the Home
Assistant app's DOCS.md as home-assistant-app.md, and site/home.md as the home
page. Run it from anywhere; zensical then builds site/.build/docs.
"""

from __future__ import annotations

import posixpath
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
OUT = SITE / ".build" / "docs"
REPO = "https://github.com/miguelangel-nubla/ipv6ddns"
BRANCH = "main"

# The repository's files the site has a page for: repository path -> page path.
PAGES: dict[str, str] = {
    "README.md": "index.md",
    "docs/README.md": "documentation.md",
    "homeassistant/addon/DOCS.md": "home-assistant-app.md",
}

# Pages the site makes, of no file of the repository: home.md links to them by these names.
SITE_ONLY = {"features.md"}

# What of docs/ is not copied.
SKIP_SUFFIXES = {".report"}

LINK = re.compile(r"(!?\[[^\]]*\]\()([^)\s]+)(\))")
SRC = re.compile(r'((?:src|srcset|href)=")([^"]+)(")')
PICTURE = re.compile(
    r'<picture>\s*<source media="\(prefers-color-scheme: dark\)" srcset="([^"]+)">\s*'
    r'<img src="([^"]+)"([^>]*)>\s*</picture>',
    re.S,
)
ALERT = re.compile(r"^> \[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\n((?:>.*\n?)*)", re.M)
ALERT_KIND = {"NOTE": "note", "TIP": "tip", "IMPORTANT": "info", "WARNING": "warning", "CAUTION": "danger"}


def page_of(repo_path: str) -> str | None:
    """The site's page of a repository file, or None when the site has none."""
    if repo_path in PAGES:
        return PAGES[repo_path]
    if repo_path.startswith("docs/"):
        page = repo_path.removeprefix("docs/")
        # A folder's README.md is the folder's index page.
        return re.sub(r"(^|/)README\.md$", r"\1index.md", page)
    return None


def rewrite_target(target: str, source_repo: str, page: str) -> str:
    """A link's target in source_repo, the repository file, for the site's page."""
    if target.startswith(f"{REPO}/blob/{BRANCH}/"):
        target_repo, _, fragment = target.removeprefix(f"{REPO}/blob/{BRANCH}/").partition("#")
    elif re.match(r"^[a-z]+:|^#|^/", target):
        return target
    else:
        path, _, fragment = target.partition("#")
        target_repo = posixpath.normpath(posixpath.join(posixpath.dirname(source_repo), path))
        if path.endswith("/"):
            target_repo += "/"
    fragment = f"#{fragment}" if fragment else ""

    if target_repo.startswith("../"):
        return target  # out of the repository: left as it is
    if target_repo in SITE_ONLY:
        return posixpath.relpath(target_repo, posixpath.dirname(page) or ".") + fragment
    target_page = page_of(target_repo.rstrip("/"))
    if target_page is not None and (ROOT / target_repo).is_file():
        return posixpath.relpath(target_page, posixpath.dirname(page) or ".") + fragment
    kind = "tree" if (ROOT / target_repo).is_dir() else "blob"
    return f"{REPO}/{kind}/{BRANCH}/{target_repo.rstrip('/')}{fragment}"


def convert(text: str, source_repo: str, page: str) -> str:
    def picture(m: re.Match[str]) -> str:
        dark, light, rest = m.group(1), m.group(2), m.group(3)
        return f'<img src="{light}#only-light"{rest}>\n<img src="{dark}#only-dark"{rest}>'

    def alert(m: re.Match[str]) -> str:
        body = re.sub(r"^> ?", "    ", m.group(2), flags=re.M)
        return f"!!! {ALERT_KIND[m.group(1)]}\n\n{body}"

    text = PICTURE.sub(picture, text)
    text = ALERT.sub(alert, text)

    def fix_md(m: re.Match[str]) -> str:
        return m.group(1) + rewrite_target(m.group(2), source_repo, page) + m.group(3)

    def fix_html(m: re.Match[str]) -> str:
        target, _, marker = m.group(2).partition("#only-")
        out = rewrite_target(target, source_repo, page)
        return m.group(1) + out + (f"#only-{marker}" if marker else "") + m.group(3)

    # Not inside code: split on fenced blocks and leave those alone.
    parts = re.split(r"(^```.*?^```)", text, flags=re.M | re.S)
    for i in range(0, len(parts), 2):
        parts[i] = SRC.sub(fix_html, LINK.sub(fix_md, parts[i]))
    return "".join(parts)


# Pages made of the code, by cargo xtask reference: their edit is in the code, not in the page.
GENERATED = {"docs/reference/configuration.md", "docs/reference/providers.md"}


def with_edit_url(text: str, source_repo: str | None) -> str:
    """The page with edit_url in its front matter: the file it is made of, for the edit button."""
    url = "none" if source_repo is None or source_repo in GENERATED else f"{REPO}/edit/{BRANCH}/{source_repo}"
    if text.startswith("---\n"):
        return f"---\nedit_url: {url}\n" + text[4:]
    return f"---\nedit_url: {url}\n---\n\n" + text


def stage_page(source_repo: str, page: str, source: Path | None = None, edit: str | None = "") -> None:
    source = source or ROOT / source_repo
    dest = OUT / page
    dest.parent.mkdir(parents=True, exist_ok=True)
    text = convert(source.read_text(encoding="utf-8"), source_repo, page)
    dest.write_text(with_edit_url(text, source_repo if edit == "" else edit), encoding="utf-8")


def stage_features() -> None:
    """features.md: the README's Features, as they are, under a title of their own."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    m = re.search(r"^## Features\n(.*?)(?=^## )", readme, re.S | re.M)
    if not m:
        raise SystemExit("README.md has no ## Features: the site's features page is made of it")
    text = (
        "---\ndescription: Everything ipv6ddns does, each with a link to where it is told.\n---\n\n"
        "# Features\n\nEverything ipv6ddns does, each with a link to where the documentation tells it.\n"
        # The README's groups, bold lines, are the page's sections.
        + re.sub(r"^\*\*([^*\n]+)\*\*$", r"## \1", m.group(1), flags=re.M)
    )
    # Its links are the README's: from the top of the repository.
    dest = OUT / "features.md"
    dest.write_text(with_edit_url(convert(text, "README.md", "features.md"), "README.md"), encoding="utf-8")


def fill_compose(home: Path) -> None:
    """The home page's Compose file: the one of docs/installation.md, so there is one to keep."""
    installation = (ROOT / "docs/installation.md").read_text(encoding="utf-8")
    m = re.search(r"^## With Docker Compose\n.*?^```yaml\n(.*?)^```", installation, re.S | re.M)
    if not m:
        raise SystemExit("docs/installation.md has no Compose file under ## With Docker Compose")
    block = "```yaml\n" + m.group(1) + "```"
    marker = re.compile(r"^( *)<!-- compose: .*?-->$", re.M)
    text = home.read_text(encoding="utf-8")
    if not marker.search(text):
        raise SystemExit("site/home.md has no <!-- compose: --> marker")
    text = marker.sub(lambda mm: "\n".join(mm.group(1) + line if line else "" for line in block.split("\n")), text)
    home.write_text(text, encoding="utf-8")


def main() -> int:
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True)

    for file in sorted((ROOT / "docs").rglob("*")):
        if file.is_dir() or file.suffix in SKIP_SUFFIXES:
            continue
        repo_path = file.relative_to(ROOT).as_posix()
        page = page_of(repo_path)
        assert page is not None
        if file.suffix == ".md":
            stage_page(repo_path, page)
        else:
            (OUT / page).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(file, OUT / page)

    stage_page("homeassistant/addon/DOCS.md", PAGES["homeassistant/addon/DOCS.md"])
    stage_features()
    # The home page is written for the site, in the README's place: its links are
    # the repository's, as if it stood at the top of it.
    stage_page("README.md", "index.md", SITE / "home.md", edit="site/home.md")
    fill_compose(OUT / "index.md")

    shutil.copy2(SITE / "_headers", OUT / "_headers")
    # The icon as PNG, for what doesn't take SVG: made of docs/images/icon.svg.
    for size in (32, 180):
        subprocess.run(
            ["rsvg-convert", "-w", str(size), "-h", str(size), "-o", str(OUT / "images" / f"icon-{size}.png"),
             str(ROOT / "docs/images/icon.svg")],
            check=True,
        )
    extra = SITE / "assets"
    if extra.exists():
        shutil.copytree(extra, OUT / "assets", dirs_exist_ok=True)
    print(f"staged {sum(1 for p in OUT.rglob('*.md'))} pages in {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
