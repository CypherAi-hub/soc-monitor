# Deployment

SOC Monitor is a 100% static Vite SPA. It has **no backend, no environment
variables, and no secrets**. Any static-host platform will serve it.

This doc covers the two most common targets (Vercel, Netlify) plus the
generic-host instructions. SPA-fallback config files are already committed
at the repo root — most platforms will just work.

## Prerequisites

- Node 20 or newer
- Repo pushed to GitHub (or any git host the platform can read)

A fresh-clone smoke test confirms the project builds from a clean state:

```bash
rm -rf node_modules dist
npm ci
npm run build         # → dist/ — ~20 KB gzip initial
npm test              # 126/126
```

## Vercel

Already configured via [`vercel.json`](../vercel.json) at the repo root:

```json
{
  "buildCommand": "npm run build",
  "outputDirectory": "dist",
  "framework": "vite",
  "rewrites": [{ "source": "/(.*)", "destination": "/index.html" }]
}
```

### One-click deploy

1. Push the repo to GitHub.
2. Go to [vercel.com/new](https://vercel.com/new), import the repo.
3. Vercel auto-detects Vite. **Leave every setting at default** — the
   build command, output dir, and SPA-rewrite are all in `vercel.json`.
4. Click Deploy.

The first deploy takes ~45 seconds. Preview deploys on every PR are free.

### Verify after deploy

```
curl -I https://<your-deploy>.vercel.app/          # 200
curl -I https://<your-deploy>.vercel.app/packets   # 200 (the rewrite is what makes this work)
curl -I https://<your-deploy>.vercel.app/flows/anything-here   # 200
```

Without the rewrite, `/packets` would 404 because there's no
`dist/packets/index.html` — the SPA renders client-side.

## Netlify

Already configured via [`netlify.toml`](../netlify.toml) at the repo root.
The same SPA-fallback rule lives in `public/_redirects` as a belt-and-
suspenders so a fresh deploy works even if `netlify.toml` is ignored.

### One-click deploy

1. Push the repo to GitHub.
2. Go to [app.netlify.com](https://app.netlify.com/start), "Import from
   Git".
3. Pick the repo. Build command and publish directory are auto-detected
   from `netlify.toml`.
4. Click Deploy.

The `netlify.toml` also sets immutable caching on `/assets/*` (the
fingerprinted bundle files) and a small set of security headers
(`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`).

## GitHub Pages

GitHub Pages doesn't support SPA rewrites natively. Two options:

### Option A: hash router (simplest)

Switch `src/main.tsx` to use `HashRouter` instead of `BrowserRouter`. URLs
become `https://you.github.io/soc-monitor/#/packets` — slightly uglier but
works without any server config.

### Option B: 404 fallback hack

Copy `dist/index.html` to `dist/404.html` after each build. GitHub Pages
serves `404.html` for unknown routes; the SPA picks up from there and
re-renders correctly.

Add to `package.json` scripts:

```json
"build:gh-pages": "npm run build && cp dist/index.html dist/404.html"
```

## Cloudflare Pages

Cloudflare reads `netlify.toml`'s redirects automatically.

1. [pages.cloudflare.com](https://pages.cloudflare.com) → connect repo.
2. Build command: `npm run build`. Output dir: `dist`.
3. The `_redirects` file in `public/` is bundled into `dist/_redirects` at
   build time, which Cloudflare honors.

## Any other static host

You need exactly one server-side rule: **return `/index.html` for any path
that isn't a static asset**.

```
# nginx
location / {
  try_files $uri $uri/ /index.html;
}
```

```
# Caddy
file_server
try_files {path} /index.html
```

```
# Apache (.htaccess in dist/)
RewriteEngine On
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule ^ index.html [L]
```

## Environment variables

There are **none**. The app reads no env vars at build time and makes no
network requests at runtime. If you fork and add a backend, the
client-side state hook (`src/lib/state.ts`) is the only place that
generates data — swap `generateDataset` and `evaluateAllRules` for `fetch`
calls there.

## Costs

- Vercel free tier: hobby projects, ~100 GB bandwidth/mo, unlimited
  previews. This app's initial bundle is 20 KB gzip — you would need a lot
  of traffic to hit the limit.
- Netlify free tier: 100 GB bandwidth/mo, similar.
- Cloudflare Pages: unlimited requests on the free tier.

For a portfolio project, expect to pay zero.

## CI

If you want a deploy gate:

```yaml
# .github/workflows/ci.yml
name: ci
on: [push, pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 20, cache: npm }
      - run: npm ci
      - run: npm run typecheck
      - run: npm test
      - run: npm run lint
      - run: npm run build
```

Vercel/Netlify will run their own builds anyway, but a CI gate gives you a
visible green checkmark on the GitHub PR before the platform's preview
deploy finishes.
