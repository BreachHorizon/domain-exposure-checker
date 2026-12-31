import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { describe, it } from "node:test";

/** The built pages in dist/site. */

const SITE = "dist/site";
const pages = readdirSync(SITE).filter((file) => file.endsWith(".html"));
const read = (file: string) => readFileSync(`${SITE}/${file}`, "utf8");
const attributes = (html: string, name: string) => [...html.matchAll(new RegExp(`\\s${name}="([^"]*)"`, "g"))].map((match) => match[1] ?? "");

describe("the built site", () => {
  it("has every page, each with its own title and one main heading", () => {
    assert.deepEqual(pages.sort(), ["404.html", "how-it-works.html", "index.html", "privacy.html", "scanner.html", "terms.html"]);
    const titles = pages.map((file) => /<title>([^<]+)<\/title>/.exec(read(file))?.[1]);
    assert.equal(new Set(titles).size, pages.length);
    for (const file of pages) {
      assert.equal(read(file).match(/<h1[ >]/g)?.length, 1, file);
      assert.ok(!read(file).includes("{{"), `${file} has an unfilled placeholder`);
    }
  });

  it("only links to pages and files that exist", () => {
    for (const file of pages) {
      for (const target of [...attributes(read(file), "href"), ...attributes(read(file), "src")]) {
        if (target.startsWith("#")) assert.ok(read(file).includes(`id="${target.slice(1)}"`), `${file}: ${target}`);
        else assert.ok([target, `${target}.html`, `${target}index.html`].some((path) => path !== "/" && existsSync(`${SITE}${path}`)), `${file}: ${target}`);
      }
    }
  });

  it("loads nothing from other sites, except the bot check", () => {
    const urls = [...pages.map(read), readFileSync(`${SITE}/app.js`, "utf8"), readFileSync(`${SITE}/styles.css`, "utf8")]
      .flatMap((text) => text.match(/https?:\/\/[\w.-]+/g) ?? []);
    assert.deepEqual([...new Set(urls)].sort(), ["http://www.w3.org", "https://challenges.cloudflare.com"]);
  });

  it("keeps page scripts and styles in files, so the security policy can stay strict", () => {
    for (const file of pages) {
      assert.doesNotMatch(read(file), /<script(?![^>]*\ssrc=)|<style|\sstyle="|\son\w+="/, file);
    }
    const headers = read("_headers");
    assert.match(headers, /default-src 'none'/);
    assert.doesNotMatch(headers, /unsafe-|script-src[^;]*\*/);
  });
});
