import type { Report } from "../src/engine/types.ts";
import { ApiError, getConfig, messageOf, requestReport, requestSample } from "./api.ts";
import { loadChallenge, passChallenge } from "./challenge.ts";
import { byId } from "./dom.ts";
import { withGuides } from "./guides.ts";
import { ownerSection } from "./owner.ts";
import { renderReport } from "./report.ts";

const form = byId<HTMLFormElement>("check");
const input = byId<HTMLInputElement>("domain");
const authorized = byId<HTMLInputElement>("authorized");
const problem = byId("problem");
const progress = byId("progress");
const output = byId("report");
const button = form.querySelector<HTMLButtonElement>("button[type=submit]")!;

/** The name sits on the horizon, with its reflection below, and shrinks to fit when it's long. */
function reflect(): void {
  const shown = input.value.trim() || input.placeholder;
  byId("reflection").textContent = shown;
  form.style.setProperty("--length", String(shown.length));
}
input.addEventListener("input", reflect);
reflect();

// Nothing is loaded from Cloudflare until someone starts using the form.
const warmUp = () => void Promise.all([loadChallenge(), getConfig()]).catch(() => undefined);
for (const control of [input, authorized]) control.addEventListener("focus", warmUp, { once: true });

function complain(message: string, control?: HTMLElement): void {
  problem.textContent = message;
  control?.setAttribute("aria-invalid", "true");
  control?.focus();
}

async function show(report: Report, sample: boolean): Promise<void> {
  const owner = !sample && (await getConfig()).ownerChecks ? ownerSection(report.domain) : null;
  output.replaceChildren(...renderReport(withGuides(report), { sample, owner, again: showForm }));
  form.hidden = true;
  output.hidden = false;
  window.scrollTo(0, 0);
  output.querySelector("h1")?.focus({ preventScroll: true });
}

function showForm(): void {
  output.replaceChildren();
  output.hidden = true;
  form.hidden = false;
  window.scrollTo(0, 0);
  input.focus();
  input.select();
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (button.disabled) return;
  problem.textContent = "";
  for (const control of [input, authorized]) control.removeAttribute("aria-invalid");
  const domain = input.value.trim();
  if (domain === "") return complain("Enter your domain first.", input);
  if (!authorized.checked) return complain("Tick the box to confirm that you may check this domain.", authorized);

  button.disabled = true;
  form.classList.add("busy");
  progress.textContent = `Checking ${domain}. This usually takes about ten seconds.`;
  const patience = setTimeout(() => (progress.textContent = "Still working. A slow website or certificate search can take up to a minute."), 15_000);
  try {
    const { mode } = await getConfig();
    if (mode === "off") throw new ApiError("paused", "Checks are paused right now. Please come back later.");
    const token = await passChallenge(byId("challenge"), "check");
    const { report } = await requestReport(domain, token);
    await show(report, false);
  } catch (error) {
    complain(messageOf(error), error instanceof ApiError && ["domain", "no-such-domain"].includes(error.code) ? input : undefined);
  } finally {
    clearTimeout(patience);
    progress.textContent = "";
    button.disabled = false;
    form.classList.remove("busy");
  }
});

byId("sample").addEventListener("click", async () => {
  try {
    await show(await requestSample(), true);
  } catch (error) {
    complain(messageOf(error));
  }
});

// Printing shows everything, and names the file after the domain.
let closed: HTMLDetailsElement[] = [];
const title = document.title;
window.addEventListener("beforeprint", () => {
  if (output.hidden) return;
  closed = [...output.querySelectorAll<HTMLDetailsElement>("details:not([open])")];
  for (const item of closed) item.open = true;
  document.title = `Breach Horizon report ${output.querySelector("h1")?.textContent ?? ""} ${new Date().toISOString().slice(0, 10)}`;
});
window.addEventListener("afterprint", () => {
  for (const item of closed) item.open = false;
  document.title = title;
});
