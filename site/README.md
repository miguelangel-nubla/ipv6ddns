# The website

The website is the documentation of `docs/`, built by [Zensical](https://zensical.org), with a home page of its own.

`docs/` stays the one source, written for GitHub. `stage.py` copies it to `.build/docs` and turns what only GitHub understands into what the site does: links out of `docs/`, the `<picture>` of the light and the dark scheme, and the alerts, `> [!NOTE]`. It adds `home.md` as the home page, `docs/README.md` as `documentation.md`, and the Home Assistant app's `DOCS.md` as `home-assistant-app.md`.

| File | What it is |
|---|---|
| `zensical.toml` | The site: its navigation, theme and Markdown extensions. A new page of `docs/` goes in `nav`, or the build fails. |
| `home.md` | The home page. Its links are written as the README's, from the top of the repository. |
| `stage.py` | Copies the pages to `.build/docs`. |
| `assets/site.css` | The home page's style. |
| `requirements.txt` | Zensical's version. |

## Building it

```sh
uv venv site/.build/venv && uv pip install --python site/.build/venv/bin/python -r site/requirements.txt
python3 site/stage.py
cd site && .build/venv/bin/zensical serve      # at http://localhost:8000, or build -s for the strict build
```

The strict build fails on a link to a page or an anchor that isn't there, and on a page left out of `nav`. Run `stage.py` again after changing `docs/`: `serve` watches `.build/docs`, not `docs/`.

## Publishing

`.github/workflows/site.yaml` builds the site on every push and pull request that changes it, and publishes it to GitHub Pages from `main`, at https://ipv6ddns.com. The repository's Pages settings must have GitHub Actions as their source, and `ipv6ddns.com` as the custom domain: a workflow's deployment takes the domain from there, not from a `CNAME` file.
