# Breach Horizon

A free, non-intrusive check of what a domain reveals in public, with plain steps to fix it.

You enter a domain you own or may check. You get a list of findings labeled **Healthy**, **Review**, **Action recommended** or **Insufficient evidence**. Each one comes with its evidence, its limits and the steps to fix it. Reports aren't stored, and there's no letter grade.

This is a preview. It isn't running on its final address yet.

## What it checks

| Anyone, after accepting the terms | Only a verified owner |
| --- | --- |
| SPF, DMARC, MTA-STS and BIMI records | Every name found in public certificates |
| DNSSEC, CAA, name servers, mail servers | DNS names that point to something that's gone |
| HTTPS, HSTS and basic browser protections | DKIM keys |
| Certificate expiry and a count of names in public logs | The certificate the server presents right now |
| `security.txt` | |

Owners prove control with a DNS TXT record.

## What it sends

One report sends the checked domain at most five ordinary HTTPS requests: the homepage and up to two redirects within the domain, `security.txt`, and the MTA-STS policy if DNS announces one. Everything else comes from public DNS and certificate logs. The report lists every request.

It never scans ports, guesses file names, logs in, connects to mail servers or tests for vulnerabilities.

**To opt out**, publish the TXT record `_breach-horizon.yourdomain.com` with the value `opt-out`. It covers the domain and everything under it. A single name, such as `www`, can also opt out on its own.

## Run it locally

You need Node.js 24 or later. On Windows, Cloudflare's local runtime also needs the [Microsoft Visual C++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist).

```sh
npm install
cp .dev.vars.example .dev.vars
npm run dev
```

The example settings use Cloudflare's public Turnstile test keys. A local copy makes real DNS, certificate and web requests, so only check domains you may check.

```sh
npm run typecheck
npm test                   # no network needed
npm run test:integration   # builds the Worker and runs it in Cloudflare's runtime
```

## Deploy the preview

There is only a preview environment, on a `workers.dev` address. The configuration has no production environment and no custom domain.

1. Create a Turnstile widget for the preview's hostname. Put its site key in `env.preview` in `wrangler.jsonc`.
2. Set the secrets:

   ```sh
   npx wrangler secret put APP_SECRET --env preview        # at least 32 random characters
   npx wrangler secret put TURNSTILE_SECRET --env preview
   npx wrangler secret put CT_API_KEY --env preview        # SSLMate, raises the search allowance
   ```

3. Run `npm run deploy:preview`. It runs the type checks and every test first.

Until the first two secrets and the site key are in place, the API answers that it isn't set up.

| Setting | What it does |
| --- | --- |
| `SERVICE_MODE` | The kill switch. `on`, `dns-only` (never contacts the checked site) or `off`. Anything else counts as `off`. |
| `OWNER_CHECKS` | `on` turns on the checks for verified owners. |
| `OPT_OUT_DOMAINS` | Optional secret: domains that opted out by asking, separated by commas. |

To link findings and blind spots to pages of your own, set `GUIDES` to a JSON file when you build:

```json
{ "dmarc": { "label": "How to set up DMARC", "url": "https://example.com/dmarc" } }
```

The keys are the IDs in `src/engine/checks`, `src/engine/owner.ts` (the part before the colon) and `src/engine/blindspots.ts`.

## Where things are

- `src/engine`: the checks. No Cloudflare code, so tests run it with made-up DNS and web servers.
- `src/guard`: domain parsing, limits, ownership proofs and the bot check.
- `src/app.ts`: the API. `src/worker.ts` connects it to Cloudflare.
- `ui`: the static site, in plain TypeScript and CSS.
- `docs/design.md`: how it works, and why.

## License

The code is under the [MIT License](LICENSE).

The fonts are not. [Schibsted Grotesk](ui/static/fonts/schibsted-grotesk-OFL.txt) and [IBM Plex Mono](ui/static/fonts/ibm-plex-mono-OFL.txt) are under the SIL Open Font License.
