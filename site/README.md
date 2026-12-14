# The website

The website is the documentation in `docs/`, built with [Zensical](https://zensical.org), plus its own home page.

`docs/` stays the single source, written for GitHub. `stage.py` copies it to `.build/docs` and converts what only GitHub understands into what the site understands: links that leave `docs/`, the light and dark `<picture>` elements, and alerts such as `> [!NOTE]`. It also adds:

- `home.md` as the home page, with the Compose file from `docs/installation.md` inserted at its `<!-- compose: -->` marker;
- `docs/README.md` as `documentation.md`, and the Home Assistant app's `DOCS.md` as `home-assistant-app.md`;
- an `edit_url` on every page, pointing at its source file, for the edit button; none on the reference, which is generated from the code;
- the icon, `docs/images/icon.svg`, as PNGs of 32 and 180 pixels, with `rsvg-convert`.

| File | What it is |
|---|---|
| `zensical.toml` | The site's navigation, theme and Markdown extensions. A new page in `docs/` must be added to `nav`, or the build fails. |
| `home.md` | The home page. Its links are written like the README's, relative to the top of the repository. |
| `stage.py` | Copies the pages to `.build/docs`. |
| `assets/site.css` | The home page's styles. |
| `overrides/` | Overridden theme templates: the icon PNGs in the page head, and the edit button using the page's `edit_url`. |
| `requirements.txt` | The pinned Zensical version. |
| `wrangler.jsonc` | The Worker that serves the site, and its domain. |
| `_headers` | The HTTP headers the site responds with. |

## Building it

```sh
uv venv site/.build/venv && uv pip install --python site/.build/venv/bin/python -r site/requirements.txt
python3 site/stage.py
cd site && .build/venv/bin/zensical serve      # at http://localhost:8000, or build -s for the strict build
```

The strict build fails on a link to a missing page or anchor, and on a page left out of `nav`. Rerun `stage.py` after changing `docs/`: `serve` watches `.build/docs`, not `docs/`.

## Publishing

Cloudflare Workers serves the site as static assets only, as configured in `wrangler.jsonc`. `.github/workflows/site.yaml` builds it on every push and pull request that changes it. It deploys a release to https://ipv6ddns.com, from `release.yaml`, so the site always documents the latest release. `main` is uploaded as a preview at `main-ipv6ddns-site.<account>.workers.dev`, and a pull request at `pr-<number>-ipv6ddns-site.<account>.workers.dev`, without changing the live site; one from a fork is only built. Running *site* by hand deploys the latest release again, or a ref given.

- `_headers` lets any origin fetch the schema, at `/reference/config.schema.json`.
- `www.ipv6ddns.com` redirects to `https://ipv6ddns.com` through a redirect rule in the Cloudflare zone, not in this repository.
- The workflow deploys with two repository secrets: `CLOUDFLARE_API_TOKEN`, a token from the "Edit Cloudflare Workers" template for the one account, and `CLOUDFLARE_ACCOUNT_ID`.

Locally, `npx wrangler@4.173.1 dev` serves `.build/site` the way Cloudflare does, with the headers, the trailing-slash redirects and the 404 page.
