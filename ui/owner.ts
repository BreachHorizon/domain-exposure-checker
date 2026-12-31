import { plural, type CertificateName, type Finding, type NameReview } from "../src/engine/types.ts";
import { ApiError, messageOf, requestChallenge, runStep, type Ownership } from "./api.ts";
import { loadChallenge, passChallenge } from "./challenge.ts";
import { copyButton, el, recordBlock } from "./dom.ts";
import { withGuide } from "./guides.ts";
import { findingTicket, requestList } from "./report.ts";

/** The proof lives in this browser only, so its owner can come back once DNS has caught up. */
const keyFor = (domain: string) => `breach-horizon:${domain}`;

function remembered(domain: string): Ownership | null {
  try {
    for (const key of Object.keys(localStorage).filter((name) => name.startsWith("breach-horizon:"))) {
      const saved = JSON.parse(localStorage.getItem(key) ?? "null") as Ownership | null;
      if (!saved || !(Date.parse(saved.expires) > Date.now())) localStorage.removeItem(key);
    }
    return JSON.parse(localStorage.getItem(keyFor(domain)) ?? "null") as Ownership | null;
  } catch {
    return null; // storage is blocked or damaged: start over
  }
}
function remember(owned: Ownership): void {
  try {
    localStorage.setItem(keyFor(owned.domain), JSON.stringify(owned));
  } catch {
    // Private browsing. The proof still works until the page closes.
  }
}

/** Keep in step with NAMES_PER_REVIEW on the server. */
const BATCH = 40;

export function ownerSection(domain: string): HTMLElement {
  const section = el("section", { class: "owner", "aria-labelledby": "owner" });
  const heading = () => el("h2", { id: "owner" }, "Is this your domain?");

  const start = () => {
    const problem = el("p", { class: "problem", role: "alert" });
    const challenge = el("div");
    const button = el("button", { type: "button", class: "primary", click: async () => {
      button.disabled = true;
      problem.textContent = "";
      try {
        const owned = await requestChallenge(domain, await passChallenge(challenge, "verify"));
        remember(owned);
        prove(owned);
      } catch (error) {
        problem.textContent = messageOf(error);
        button.disabled = false;
      }
    }, pointerenter: () => void loadChallenge().catch(() => undefined) }, "Get a DNS record");
    section.replaceChildren(heading(),
      el("p", {}, "Prove that you control it with a DNS record, and you can also:"),
      el("ul", {},
        el("li", {}, "list every name found in public certificates"),
        el("li", {}, "find DNS names that point to something that's gone"),
        el("li", {}, "check your DKIM keys"),
        el("li", {}, "read the certificate your server presents right now.")),
      button, challenge, problem);
  };

  const prove = (owned: Ownership) => {
    const problem = el("p", { class: "problem", role: "alert" });
    const button = el("button", { type: "button", class: "primary", click: async () => {
      button.disabled = true;
      problem.textContent = "";
      try {
        const { inventory } = await runStep("inventory", owned);
        tools(owned, inventory.names, inventory.complete);
      } catch (error) {
        // The certificate search can fail after the record was accepted. The other checks still work.
        if (error instanceof ApiError && error.code === "certificates") return tools(owned, [], false, error.message);
        problem.textContent = messageOf(error);
        button.disabled = false;
      }
    } }, "I've added it, check now");
    section.replaceChildren(heading(),
      el("p", {}, "Add this record where you manage your DNS, then come back to this page. Most providers add your domain to the name for you, so check that it doesn't appear twice."),
      recordBlock(owned.record), button, problem,
      el("p", { class: "fine" }, `The record is public, but it only works together with a proof kept in this browser until ${new Date(owned.expires).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}. `,
        el("button", { type: "button", class: "link", click: () => forget(owned) }, "Forget it")));
  };

  const forget = (owned: Ownership) => {
    try {
      localStorage.removeItem(keyFor(owned.domain));
    } catch {
      // Nothing was saved.
    }
    start();
  };

  const tools = (owned: Ownership, names: CertificateName[], complete: boolean, failure?: string) => {
    const title = el("h2", { id: "owner", tabindex: "-1" }, `You control ${domain}`);
    section.replaceChildren(title,
      el("p", {}, "When you're done, delete the TXT record. That ends access to these checks."),
      inventoryPanel(names, complete, failure),
      names.length > 0 ? danglingPanel(owned, names) : "",
      dkimPanel(owned), certificatePanel(owned),
      el("p", { class: "fine" }, el("button", { type: "button", class: "link", click: () => forget(owned) }, "Forget this verification")));
    title.focus();
  };

  const saved = remembered(domain);
  if (saved) prove(saved);
  else start();
  return section;
}

/** A titled block with one button and a place for its results. */
function panel(title: string, about: string, label: string, run: (show: (...nodes: (Node | string)[]) => void) => Promise<void>, ...inputs: Node[]): HTMLElement {
  const results = el("div", { class: "results", "aria-live": "polite" });
  const button = el("button", { type: "button", click: async () => {
    button.disabled = true;
    results.replaceChildren(el("p", {}, "Checking…"));
    try {
      await run((...nodes) => results.replaceChildren(...nodes));
    } catch (error) {
      results.append(el("p", { class: "problem" }, messageOf(error)));
    }
    button.disabled = false;
  } }, label);
  return el("div", { class: "panel" }, el("h3", {}, title), el("p", {}, about), ...inputs, button, results);
}

function inventoryPanel(names: CertificateName[], complete: boolean, failure?: string): HTMLElement {
  const body = failure !== undefined ? [el("p", { class: "problem" }, failure)]
    : names.length === 0 ? [el("p", {}, "The logs hold no unexpired certificate for this domain.")]
    : [
      el("p", {}, `${plural(names.length, "name")} in current public certificates.${complete ? "" : " The list may be incomplete."} Anyone can look these up. Check that you recognize each one.`),
      el("details", { open: names.length <= 12 }, el("summary", {}, "Show the names"),
        el("div", { class: "table" }, el("table", {},
          el("thead", {}, el("tr", {}, ...["Name", "Issued by", "Expires"].map((heading) => el("th", { scope: "col" }, heading)))),
          el("tbody", {}, ...names.map(({ name, issuers, expires }) => el("tr", {}, el("td", {}, el("code", {}, name)), el("td", {}, issuers.join(", ")), el("td", {}, expires))))))),
      copyButton("Copy the list", () => names.map(({ name, issuers, expires }) => [name, issuers.join("; "), expires].join("\t")).join("\n")),
    ];
  return el("div", { class: "panel" }, el("h3", {}, "Names in public certificates"), ...body);
}

const STATES: Record<NameReview["state"], string> = {
  "possibly-dangling": "Points to something that's gone",
  "broken-alias": "Points to a missing name of yours",
  "needs-review": "Can't tell from DNS. Check with the service that it's still yours",
  unknown: "Lookup failed",
  "not-in-dns": "Not in DNS any more",
  "no-ipv4": "In DNS, but without an IPv4 address",
  resolves: "Resolves",
};

function danglingPanel(owned: Ownership, all: CertificateName[]): HTMLElement {
  const names = all.map(({ name }) => name).filter((name) => !name.startsWith("*."));
  return panel("Names that point to something that's gone", "If you delete a cloud service but keep its DNS record, someone else may be able to claim that address. We only look at DNS. We never contact the service or try to claim anything.",
    `Check ${plural(names.length, "name")}`, async (show) => {
      const reviewed: NameReview[] = [];
      const findings: Finding[] = [];
      let stopped = "";
      for (let from = 0; from < names.length && stopped === ""; from += BATCH) {
        show(el("p", {}, `Checked ${from} of ${names.length}…`));
        try {
          const result = await runStep("names", owned, { names: names.slice(from, from + BATCH) });
          reviewed.push(...result.names);
          findings.push(...result.findings);
        } catch (error) {
          stopped = messageOf(error);
        }
      }
      const order = Object.keys(STATES);
      const listed = reviewed.filter(({ state }) => state !== "resolves").sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state));
      show(
        el("p", {}, `Checked ${plural(reviewed.length, "name")}. ${findings.length === 0 ? "None of them points to something that's gone." : `${plural(findings.length, "name")} ${findings.length === 1 ? "needs" : "need"} attention.`}`),
        stopped === "" ? "" : el("p", { class: "problem" }, `We stopped early. ${stopped}`),
        ...findings.map((item) => findingTicket(withGuide(item), owned.domain, false)),
        listed.length === 0 ? "" : el("details", {}, el("summary", {}, `${plural(listed.length, "name")} that didn't simply resolve`),
          el("div", { class: "table" }, el("table", {},
            el("thead", {}, el("tr", {}, ...["Name", "What we saw", "Points to"].map((heading) => el("th", { scope: "col" }, heading)))),
            el("tbody", {}, ...listed.map(({ name, state, target, service }) => el("tr", {}, el("td", {}, el("code", {}, name)), el("td", {}, STATES[state]), el("td", {}, target === null ? "" : `${target}${service ? ` (${service})` : ""}`))))))),
      );
    });
}

function dkimPanel(owned: Ownership): HTMLElement {
  const input = el("input", { id: "selectors", type: "text", autocomplete: "off", autocapitalize: "none", spellcheck: "false", placeholder: "selector1, mail2026" });
  return panel("DKIM keys", "DKIM signs your mail. Each key sits under a name, called a selector, that can't be looked up from outside. We try the common ones. If you know yours, add them: open a message you sent and look for s= in its DKIM-Signature header.",
    "Check DKIM", async (show) => {
      const selectors = input.value.split(/[\s,]+/).filter(Boolean);
      const { findings, requests } = await runStep("dkim", owned, { selectors });
      show(...findings.map((item) => findingTicket(withGuide(item), owned.domain, true)), requestList(requests, "Requests for this check"));
    }, el("label", { for: "selectors" }, "Selectors, up to five (optional)"), input);
}

function certificatePanel(owned: Ownership): HTMLElement {
  return panel("The certificate your server presents", "Public logs show which certificates were issued, not which one you use. This connects to your website, reads the certificate and closes the connection. It doesn't work for sites behind Cloudflare.",
    "Read the certificate", async (show) => {
      const { findings, requests } = await runStep("tls", owned);
      show(...findings.map((item) => findingTicket(withGuide(item), owned.domain, true)), findings.length === 0 ? el("p", {}, "This domain has no website address, so there's no certificate to read.") : "", requestList(requests, "Requests for this check"));
    });
}
