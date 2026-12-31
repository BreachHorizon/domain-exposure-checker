# Design notes

## Principles

- **Unknown is never bad news, and never good news.** A lookup that failed becomes "Insufficient evidence". It never becomes "missing", "not applicable" or "healthy".
- **Optional is not a problem.** A domain without DNSSEC, CAA, MTA-STS, BIMI, a Content Security Policy or `security.txt` gets a short list of extras, not a warning.
- **Every finding is a ticket.** It says what was seen, what that can't show, why it matters, how to fix it, what the fix could break, who usually does it and how to check it afterwards.
- **No grade.** One letter would hide the difference between "all good" and "we couldn't tell".
- **Every request is listed**, whether it went to DNS, to another service or to the site.

## One report

1. The API checks the request's origin, type and size, applies the short-term limit and parses the domain.
2. The visitor's acceptance of the terms and the Turnstile token are checked. Then the daily limits.
3. The opt-out record is looked up. If it's there, the check stops.
4. DNS lookups run through Cloudflare's resolver over HTTPS.
5. If there's something to request from the site, its own daily allowance is taken and the direct requests go out. The certificate logs are searched at the same time.
6. The checks turn all of that into findings. The report goes to the browser and isn't kept.

A free Worker may send 50 outside requests per visitor request. A report stops at 48: 36 DNS lookups, 6 certificate searches, 5 requests to the site and the bot check. A check that runs out of requests reports "Insufficient evidence".

## Requests to a checked site

`src/engine/site.ts` is the only code that sends HTTP requests to a checked domain. Every request, including each redirect, has to pass these rules:

- HTTPS on its normal port, GET only, without cookies or credentials.
- The host is the registrable domain or a name under it.
- The host hasn't opted out. This is looked up for every name, not only the one that was entered. If the lookup fails, nothing is sent.
- All of the host's IPv4 and IPv6 addresses are public. If one of the two lookups failed, nothing is sent.
- The request budget isn't used up.

**DNS rebinding.** A name could change its address between our lookup and Cloudflare's. Two things cover that gap. The Worker has no private network behind it, and Cloudflare's network refuses private addresses when it connects. The `global_fetch_strictly_public` flag also makes a request to our own zone come in through the front door, like any visitor's, so a check can't get around its security settings.

The live certificate check goes one step further. It connects to the address that was just checked, not to the name.

## Text from the checked domain

DNS records, headers and certificates can hold anything, and someone will paste the report into a ticket.

- The page only inserts them as text, never as HTML or as links.
- Inside a sentence, record text is always marked as code (`quote`).
- Names have one form in the code: anything but letters, digits, hyphens and underscores is written as `\DDD`, the way DNS tools do it. They turn back into the exact bytes only inside a DNS question.
- A redirect to a host with unusual characters in its name isn't followed.
- The API spells out invisible characters, such as `<U+202E>`, which reverses the reading direction. It also cuts very long values and long lists of records. Together with the rules above, that keeps a pasted report free of someone else's links and images.

## Proving ownership

There's no database, so the proof has two halves:

- a **record** to publish, `_breach-horizon.<domain> TXT bh-verify=…`
- a **proof** that stays in the owner's browser.

Both are derived from the same random value, domain and expiry with a secret only the server holds. The record is public, so on its own it's useless. The proof does nothing until the record is published. Both last 72 hours, because someone else often manages the DNS. The record is looked up again before every owner check, so deleting it ends access.

A record behind an alias doesn't count, because someone else could be answering.

## The live certificate check

Workers can't show the certificate of a server they connect to. `src/engine/tls.ts` therefore does the first half of a TLS handshake itself: it sends a ClientHello, reads up to the Certificate message and closes the connection. It supports TLS 1.3 with X25519 or P-256, and TLS 1.2. It sends no application data. It reports what the server presents and doesn't decide whether to trust it.

Workers can't open raw connections to Cloudflare's own addresses, so a site behind Cloudflare gets "Insufficient evidence" here.

## Names that point to something that's gone

Owner only, and DNS only. If an alias leads to a name that doesn't exist, it's reported. Some services answer for every name, whether or not it's in use. Those are listed for the owner to check. The services are never contacted, and nothing is ever claimed.

## Limits

Counters live in Durable Objects. They're named by a keyed hash that changes daily and delete themselves after about 25 hours. They never hold an IP address or a domain. The numbers are in `src/guard/limits.ts`, and the public pages take theirs from the same place.

An owner check counts against the domain and the service only once its record has been found. Until then it only counts against the visitor, so nobody can use up the owner's allowance or everyone's.

## Rules worth knowing

- DMARC follows RFC 9989 (May 2026), which replaced RFC 7489. Policies are found by walking up the DNS tree, `pct` is retired and `t=y` lowers a policy by one step.
- SPF is validated as a whole before anything is counted, because one mistake anywhere makes the whole record an error (RFC 7208).
- `p=reject` is only suggested to a domain that says it neither sends nor receives mail. Other domains start with monitoring.
- A certificate is due for renewal in the last part of its life, not on a fixed number of days. Lifetimes keep getting shorter.
- DKIM selectors can't be listed from outside, so an empty result is never reported as "DKIM is missing".

Change `RULES_VERSION` in `src/engine/run.ts` whenever a rule changes.

## Known limits

- DNS answers come from one resolver at one moment.
- The certificate search has an hourly allowance, and on a busy day it needs ten seconds for an answer or refuses. A report waits at most 12 seconds. Without an answer it still works, but expiry and the name count become "Insufficient evidence" and "not counted".
- Direct requests come from Cloudflare's network. Some sites block those, or show a bot page instead.
- Large certificate search results can go over the free plan's CPU limit.
- The live certificate check only uses IPv4.
- The daily limit for the whole service keeps costs down. Someone with many addresses who also passes the bot check could use it up for the day.
