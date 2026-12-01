#!/usr/bin/env node
// sprint F4: honest website numbers. Every percentage or "1 in N" figure on the website
// (web/*.html) must have a source next to it: a real http(s) link or a repo file reference
// (README.md, docs/..., scripts/..., data/...) in the same paragraph or list item.
// A number we cannot back up does not belong on the site. Run: node scripts/test_web_claims.js
// (exit 1 on failure). Also usable as a module: checkHtml(html) returns the problems found.
"use strict";
const assert = require("assert");
const fs = require("fs");
const path = require("path");

// Figures that state a measured rate: "70.2%", "12 percent", "1 in 175", "one in five", "3 out of 10".
const WORD_NUMBER = "one|two|three|four|five|six|seven|eight|nine|ten|twenty|fifty|a\\s+hundred|a\\s+thousand|a\\s+million";
const FIGURE = new RegExp(
  "\\d+(?:[.,]\\d+)?\\s?(?:%|&#37;|&percnt;|per\\s?cent\\b)" +
    `|\\b(?:\\d[\\d,]*|${WORD_NUMBER})\\s+(?:in|out\\s+of)\\s+(?:\\d[\\d,]*|${WORD_NUMBER})\\b`,
  "gi"
);
// A source: a real web link (not "#", not javascript:) or a reference to a file in this repository.
const LINK = /<a\b[^>]*\bhref\s*=\s*["']https?:\/\/[^"'\s]+["']/i;
const REPO_REF = /\b(?:README\.md|FEATURES\.md|(?:docs|scripts|data)\/[\w./-]+)/;
// Paragraph-like blocks end at these closing tags; a figure and its source must share one.
const BLOCK_END = /<\/(?:p|li|dd|dt|td|th|figcaption|blockquote|h[1-6]|div|section|header|footer|main|nav|dl|ul|ol|table)\s*>/i;
// Attributes whose text people read (or search engines show): they cannot hold a link, so no figures.
const READ_ATTRS = /\b(?:content|title|alt|aria-label|placeholder)\s*=\s*("([^"]*)"|'([^']*)')/gi;

function textOf(html) {
  return html
    .replace(/<[^>]*>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();
}

function checkHtml(html) {
  if (typeof html !== "string") return [];
  const problems = [];
  // Code and comments are not read by visitors (CSS widths such as 100% are not claims).
  const page = html
    .replace(/<!--[\s\S]*?(?:-->|$)/g, " ")
    .replace(/<script\b[\s\S]*?(?:<\/script\s*>|$)/gi, " ")
    .replace(/<style\b[\s\S]*?(?:<\/style\s*>|$)/gi, " ")
    .replace(/\bstyle\s*=\s*("[^"]*"|'[^']*')/gi, " ");

  let m;
  READ_ATTRS.lastIndex = 0;
  while ((m = READ_ATTRS.exec(page)) !== null) {
    const value = m[2] !== undefined ? m[2] : m[3];
    const figures = value.match(FIGURE);
    if (figures) problems.push({ figure: figures[0], text: value.slice(0, 160), where: "attribute" });
  }

  for (const block of page.split(BLOCK_END)) {
    const text = textOf(block);
    const figures = text.match(FIGURE);
    if (!figures) continue;
    if (LINK.test(block) || REPO_REF.test(text)) continue;
    problems.push({ figure: figures[0], text: text.slice(0, 160), where: "text" });
  }
  return problems;
}

module.exports = { checkHtml };

if (require.main === module) {
  // Bad example: a number with nothing to back it up.
  assert.strictEqual(checkHtml("<p>It catches 99.9% of malware.</p>").length, 1);
  assert.strictEqual(checkHtml("<dd>It wrongly flagged about 1 in 175 safe programs.</dd>").length, 1);
  assert.strictEqual(checkHtml("<p>One in five people click through.</p>").length, 1);
  assert.strictEqual(checkHtml("<li>3 out of 10 warnings are ignored</li>").length, 1);
  // A source in a different paragraph does not count.
  assert.strictEqual(checkHtml('<p>It catches 99%.</p><p><a href="https://example.org/study">study</a></p>').length, 1);
  // A figure in the page description cannot carry a source.
  assert.strictEqual(checkHtml('<meta name="description" content="Stops 99% of threats">').length, 1);

  // Clean examples: the same figures with a source next to them, and pages with no figures.
  assert.deepStrictEqual(checkHtml('<p><strong>70.2%</strong> <span>of warnings. <a href="https://www.usenix.org/x">Study</a></span></p>'), []);
  assert.deepStrictEqual(checkHtml("<dd>About 1 in 175 (0.57%), measured as in docs/TECHNICAL.md.</dd>"), []);
  assert.deepStrictEqual(checkHtml("<p>Version 0.5.0, 22 MB, Windows 10/11, ratio 1028.6:1.</p>"), []);
  assert.deepStrictEqual(checkHtml('<style>.a{width:100%}</style><div style="width:50%"><p>Hello</p></div>'), []);
  assert.deepStrictEqual(checkHtml("<script>const x = '50%';</script><!-- 10% --><p>Hi</p>"), []);

  // Weakening attempts: a link that goes nowhere is not a source.
  assert.strictEqual(checkHtml('<p>It catches 99%. <a href="#">Source</a></p>').length, 1);
  assert.strictEqual(checkHtml('<p>It catches 99%. <a href="javascript:void(0)">Source</a></p>').length, 1);
  assert.strictEqual(checkHtml('<p>It catches 99%. <a href="https://">Source</a></p>').length, 1);
  // A figure hidden in a span inside the same paragraph is still found.
  assert.strictEqual(checkHtml("<p>We are <span>1 in 200</span> wrong.</p>").length, 1);

  // Malformed input: never throws, still finds figures in broken markup.
  assert.deepStrictEqual(checkHtml(""), []);
  assert.deepStrictEqual(checkHtml(null), []);
  assert.deepStrictEqual(checkHtml(undefined), []);
  assert.deepStrictEqual(checkHtml(42), []);
  assert.strictEqual(checkHtml("<p>Catches 80% <a href=").length, 1);
  assert.strictEqual(checkHtml("<p><script>unterminated 5%").length, 0);
  assert.strictEqual(checkHtml("<!-- never closed 5% <p>").length, 0);

  // Huge input: a large page is checked without hanging (the figure at the end is still found).
  const huge = "<p>plain words</p>".repeat(100000) + "<p>" + "a".repeat(200000) + " 12%</p>";
  const started = Date.now();
  assert.strictEqual(checkHtml(huge).length, 1);
  assert.ok(Date.now() - started < 20000, "a large page took too long to check");

  // The real website: every figure has a source next to it.
  const webDir = path.join(__dirname, "..", "web");
  const pages = fs.readdirSync(webDir).filter((f) => f.toLowerCase().endsWith(".html"));
  assert.ok(pages.includes("index.html"), "web/index.html not found");
  let failed = false;
  for (const name of pages) {
    for (const p of checkHtml(fs.readFileSync(path.join(webDir, name), "utf8"))) {
      failed = true;
      console.error(`web/${name}: "${p.figure}" has no source link or repo reference next to it (${p.where}): ${p.text}`);
    }
  }
  if (failed) process.exit(1);
  console.log(`web claims tests passed (${pages.length} pages checked)`);
}
