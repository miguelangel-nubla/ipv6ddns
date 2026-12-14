# The website

The website is the documentation of `docs/`, built by [Zensical](https://zensical.org), with a home page of its own.

`docs/` stays the one source, written for GitHub. `stage.py` copies it to `.build/docs` and turns what only GitHub understands into what the site does: links out of `docs/`, the `<picture>` of the light and the dark scheme, and the alerts, `> [!NOTE]`. It adds:

- `home.md` as the home page, with the Compose file of `docs/installation.md` where its `<!-- compose: -->` marker is;
- the README's Features as `features.md`, their groups as its sections;
- `docs/README.md` as `documentation.md`, and the Home Assistant app's `DOCS.md` as `home-assistant-app.md`;
- an `edit_url` on every page, the file it is made of, for its edit button; none on the reference, which is made of the code;
- the icon, `docs/images/icon.svg`, as PNGs of 32 and 180 pixels, with `rsvg-convert`.

| File | What it is |
|---|---|
| `zensical.toml` | The site: its navigation, theme and Markdown extensions. A new page of `docs/` goes in `nav`, or the build fails. |
| `home.md` | The home page. Its links are written as the README's, from the top of the repository. |
| `stage.py` | Copies the pages to `.build/docs`. |
| `assets/site.css` | The home page's style. |
| `overrides/` | The theme's templates changed: the icon's PNGs in the head, and the edit button by the page's `edit_url`. |
| `requirements.txt` | Zensical's version. |
| `wrangler.jsonc` | The Worker that serves the site, and its domain. |
| `_headers` | The headers of its answers. |

## Building it

```sh
uv venv site/.build/venv && uv pip install --python site/.build/venv/bin/python -r site/requirements.txt
python3 site/stage.py
cd site && .build/venv/bin/zensical serve      # at http://localhost:8000, or build -s for the strict build
```

The strict build fails on a link to a page or an anchor that isn't there, and on a page left out of `nav`. Run `stage.py` again after changing `docs/`: `serve` watches `.build/docs`, not `docs/`.

## Publishing

The site is served by Cloudflare Workers, as static assets alone: `wrangler.jsonc`. `.github/workflows/site.yaml` builds it on every push and pull request that changes it, deploys `main` to https://ipv6ddns.com, and uploads `dev` as a preview, at `dev-ipv6ddns-site.<account>.workers.dev`, without changing the site. A pull request is built, and not deployed.

- `_headers` is the answers' headers: the schema, at `/reference/config.schema.json`, may be fetched from any origin.
- `www.ipv6ddns.com` is a redirect rule of the zone, to `https://ipv6ddns.com`, kept in Cloudflare and not here.
- The repository's secrets `CLOUDFLARE_API_TOKEN`, a token of the template "Edit Cloudflare Workers" for the one account, and `CLOUDFLARE_ACCOUNT_ID` are what the workflow deploys with.

Locally, `npx wrangler@4.173.1 dev` serves `.build/site` as Cloudflare does, with the headers, the redirects to a trailing slash and the 404 page.
