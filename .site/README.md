# Learning site

This directory builds a static website from the repository's own guides. Lab walkthroughs, concepts and reference pages are rendered from their Markdown at build time. A short teaching layer frames each lab: its question, what to look for and how to run it. Procedures stay in the lab READMEs.

## Build and preview

Use Node.js 22.23.4 or newer, Python 3 and a Git checkout. Python reads the `SCENARIOS` table in `scripts/runtime.py`, as `make help` does. Git lists the tracked files that the site may render or link to, and the build reads their contents from the working tree, so an edit to a tracked file shows up before you commit it.

```bash
cd .site
npm ci
npm run check     # types, unit tests, a build under /evpn-fabric-lab/, then a build at /
npm run preview   # serves dist/ at http://localhost:4321/
npm run dev       # live reload while editing
```

`make site` at the repository root runs `npm ci` and `npm run check`.

`npm run dev` reloads the site's own code as you edit it. It does not watch repository Markdown, the inventory, `versions.env` or `scripts/runtime.py`, so restart it or rebuild after you change those. When Astro runs the dev server in the background, `npx astro dev stop` in `.site` stops it.

## Deploy to Cloudflare Pages

[GitHub Actions](../.github/workflows/static.yml) runs `make test-static` on Python 3.11, 3.12 and 3.13 and builds the site once with `make site`. Each Python version finishes even if another fails. Pull requests stop after the checks. On a push to `main`, all three test jobs and the site build must pass before Wrangler uploads the verified `.site/dist/` artifact to the `evpn-fabric-lab` Pages project at [evpn.restack.tech](https://evpn.restack.tech/).

The `cloudflare-pages` GitHub environment allows deployments from the `main` branch only. It holds `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_API_TOKEN`. To rotate the token, create an account token with only **Pages Write**, replace the environment secret and verify a deployment before revoking the old token.

If an upload fails, rerun the failed job while the commit is still at the tip of `main`. The build artifact expires after seven days. After that, rerun all jobs on the latest commit.

## Serve under a path

The site assumes no domain. Set `SITE_BASE` to serve it under a path, and use the same value for the preview. `SITE_URL` is optional and only adds canonical links.

```bash
SITE_BASE=/evpn-fabric-lab/ npm run build
SITE_BASE=/evpn-fabric-lab/ npm run preview   # http://localhost:4321/evpn-fabric-lab/
```

## Where each part comes from

| On the site | Source |
| --- | --- |
| Lab, concept and reference pages | Markdown under `labs/`, `docs/`, `images/frr-mh/` and `tests/fixtures/`, mapped to routes in `src/lib/routes.ts` |
| Start page sections | The README sections listed in `START_SECTIONS` |
| Lab questions, summaries and notes | `src/lib/catalog.ts`, one entry per directory under `labs/` |
| `LAB` and `SCENARIO` names | The `SCENARIOS` table in `scripts/runtime.py`, read at build time |
| Home experiments | Lab 03 and 04 records in `docs/integration-results.md` and `tests/fixtures/eve/` |
| EVE-NG chooser | `docs/eve-ng.md` and the linked lab guides |
| Lab 01 figure | `inventory/fabric.yaml` and the uplink cut recorded in `docs/clean-host.md` |
| Pinned versions | `versions.env` |
| Make targets | The root `Makefile` and the descriptions in `src/lib/content.ts` |

Each note in the catalog says where its claim comes from. **Check** is something the guide tells you to look for in your own run. **Recorded** quotes one named run. **Predict** is a question to answer before you look.

Links resolve the way GitHub resolves them. A link to another rendered document becomes a site page. A link to any other tracked file opens it on GitHub. Mermaid flowcharts are drawn in the browser from their source, which stays available under each drawing.

## What stops the build

- A link to a file that Git does not track, or to a heading that does not exist.
- Raw HTML in a document, other than `<br>` in a table cell.
- A catalog that no longer matches the repository: a lab directory, a `LAB` value, a concept file, a reference document, a make target or a heading the teaching layer points to.
- A change to the recorded uplink cut that the figure's parser cannot read.

After `astro build`, `scripts/verify-dist.ts` reads the output and fails on any internal link, anchor or asset that leads nowhere, any URL outside the base path, a GitHub link to a file that Git does not track, a page whose code blocks differ from the source, and the build machine's checkout path, home directory or Git email in the output or in `.site/`. To check more terms without committing them, put them one per line in a file outside the repository and set `EFL_SITE_PRIVATE_TERMS` to its path.

## Tests

`npm test` runs `node --test` over `tests/`:

| File | Covers |
| --- | --- |
| `routes.test.ts` | How a repository link becomes a page, a GitHub link or a build error |
| `markdown.test.ts` | GitHub heading anchors, exact code, diagrams, tables and section splitting |
| `replay.test.ts` | Home controls and the Type 2, 3 and 5 results from the Lab 03 and 04 captures and route tables |
| `verify.test.ts` | The post-build checks on small hand-written pages |
| `content.test.ts` | The real repository: 10 labs, 13 `LAB` values with 37 fault scenarios between them, the Lab 01 figure and the search index. Phase 0 has four scenarios, and the stretched cases of Labs 04 and 05 have none. |

## Layout

| Path | Contents |
| --- | --- |
| `src/lib/` | Build-time model: repository access, routes, Markdown, catalog, figure data, search index and output checks |
| `src/pages/` | Home, start, index pages and one route for every rendered document |
| `src/components/`, `src/layouts/` | Page parts and the documentation layout |
| `src/client/` | Browser behaviour: copy buttons, search, diagrams, contents tracking, scroll regions and the menu |
| `src/styles/` | The dark Restack tokens and the reading styles |
| `scripts/verify-dist.ts` | The post-build check |
