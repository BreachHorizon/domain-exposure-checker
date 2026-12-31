import type { Status } from "../src/engine/types.ts";

type Child = Node | string | null | undefined | false;
type Props = Record<string, string | boolean | ((event: Event) => void)>;

/** Builds an element. Text always goes in as text, so nothing from a checked domain can become markup. */
export function el<K extends keyof HTMLElementTagNameMap>(tag: K, props: Props = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (typeof value === "function") node.addEventListener(name, value);
    else if (value !== false) node.setAttribute(name, value === true ? "" : value);
  }
  node.append(...children.filter((child) => child instanceof Node || typeof child === "string"));
  return node;
}

/** Sentences mark record text with backticks. */
export const prose = (text: string): Child[] => text.split("`").map((part, index) => (index % 2 === 1 ? el("code", {}, part) : part));

export function byId<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing #${id}`);
  return node as T;
}

/** Opens in a new tab, because leaving the page would lose the report. */
export function link(label: string, url: string): HTMLAnchorElement {
  return el("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, label, el("span", { class: "hidden" }, " (opens in a new tab)"));
}

/** Each status has its own shape, so it never depends on color alone. */
const SHAPES: Record<Status, string[]> = {
  action: ["M10 1.8 19 17.6H1Z"],
  review: ["M10 1.5a8.5 8.5 0 1 0 0 17 8.5 8.5 0 0 0 0-17Zm0 2a6.5 6.5 0 1 1 0 13 6.5 6.5 0 0 1 0-13Z", "M10 6.8a3.2 3.2 0 1 0 0 6.4 3.2 3.2 0 0 0 0-6.4Z"],
  unknown: ["M2 9h5v2H2ZM13 9h5v2h-5ZM7.5 9h5v2h-5Z"],
  healthy: ["M8.1 15.6 2.6 10.1 4.4 8.3l3.7 3.7 7.5-7.5 1.8 1.8Z"],
};

export function icon(status: Status): SVGSVGElement {
  const namespace = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(namespace, "svg");
  svg.setAttribute("viewBox", "0 0 20 20");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", `icon ${status}`);
  for (const shape of SHAPES[status]) {
    const path = document.createElementNS(namespace, "path");
    path.setAttribute("d", shape);
    svg.append(path);
  }
  return svg;
}

export function copyButton(label: string, text: () => string, props: Props = {}): HTMLButtonElement {
  const said = el("span", { "aria-live": "polite" }, label);
  const button = el("button", { type: "button", ...props, click: async () => {
    try {
      await navigator.clipboard.writeText(text());
      said.textContent = "Copied";
    } catch {
      said.textContent = "Couldn't copy";
    }
    setTimeout(() => (said.textContent = label), 2000);
  } }, said);
  return button;
}

/** A DNS record, with a copy button for each value someone has to paste. */
export function recordBlock(record: { name: string; type: string; value: string }): HTMLElement {
  const row = (label: string, value: string, copy: boolean) =>
    el("div", {}, el("dt", {}, label), el("dd", {}, el("code", {}, value), copy && copyButton("Copy", () => value, { class: "copy", "aria-label": `Copy the ${label.toLowerCase()}` })));
  return el("dl", { class: "record" }, row("Name", record.name, true), row("Type", record.type, false), row("Value", record.value, true));
}
