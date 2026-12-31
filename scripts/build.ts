import { build } from "esbuild";
import { cp, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { RULES_VERSION, SITE_LIMIT } from "../src/engine/run.ts";
import { DAILY } from "../src/guard/limits.ts";
import { sampleReport } from "./sample.ts";

/** Builds the static site into dist/site. Limits quoted on the pages come from the code that enforces them. */

const OUT = "dist/site";
const WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"];
const FACTS: Record<string, string> = {
  rules: RULES_VERSION,
  "site-requests": WORDS[SITE_LIMIT] ?? String(SITE_LIMIT),
  "site-reports": WORDS[DAILY.site] ?? String(DAILY.site),
};

const fill = (text: string, values: Record<string, string>): string =>
  text.replace(/\{\{([\w-]+)\}\}/g, (_, name: string) => {
    const value = values[name];
    if (value === undefined) throw new Error(`no value for {{${name}}}`);
    return value;
  });

await rm(OUT, { recursive: true, force: true });
await mkdir(OUT, { recursive: true });
await cp("ui/static", OUT, { recursive: true });

const layout = await readFile("ui/layout.html", "utf8");
for (const file of await readdir("ui/pages")) {
  const source = await readFile(`ui/pages/${file}`, "utf8");
  const match = /^<!--\n([\s\S]*?)\n-->\n([\s\S]*)$/.exec(source.replaceAll("\r\n", "\n"));
  if (!match) throw new Error(`${file} has no settings at the top`);
  const settings = Object.fromEntries((match[1] ?? "").split("\n").map((line) => [line.slice(0, line.indexOf(":")), line.slice(line.indexOf(":") + 1).trim()]));
  const page = fill(layout, { title: settings.title ?? "", description: settings.description ?? "", class: settings.class ?? "", content: fill((match[2] ?? "").trim(), FACTS) });
  const path = `/${file.replace(/(?:index)?\.html$/, "")}`;
  await writeFile(`${OUT}/${file}`, page.replaceAll(`<a href="${path}">`, `<a href="${path}" aria-current="page">`));
}

// A copy of this site can link each finding to a page of its own. See the README.
const guides: unknown = process.env.GUIDES ? JSON.parse(await readFile(process.env.GUIDES, "utf8")) : {};

await build({
  entryPoints: { app: "ui/main.ts", styles: "ui/styles.css" }, outdir: OUT, bundle: true, minify: true, format: "esm", target: "es2022",
  external: ["/fonts/*"], legalComments: "none", logLevel: "warning", define: { SITE_GUIDES: JSON.stringify(guides) },
});
await writeFile(`${OUT}/sample.json`, JSON.stringify(await sampleReport()));
