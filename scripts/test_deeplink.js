#!/usr/bin/env node
// sprint F6: thenex:// link on Windows. Checks that the Windows installer registers the link and
// removes it again on uninstall (same hive, same key), that it starts the installed desktop app
// with the link as its only argument, and that the app, the Mac bundle and the website all use
// the same thenex://open address. The Rust side (which links are allowed) is tested in
// crates/the-nex-gui/src/deeplink.rs.
// Run: node scripts/test_deeplink.js  (exit 1 on failure)
"use strict";
const assert = require("assert");
const fs = require("fs");
const path = require("path");

const root = path.join(__dirname, "..");
const read = (...p) => fs.readFileSync(path.join(root, ...p), "utf8").replace(/\r\n/g, "\n");

/** Text of one NSIS section, from its `Section "<name>"` line to the next SectionEnd. */
function section(nsi, name) {
  const start = nsi.indexOf(`Section "${name}"`);
  if (start < 0) return "";
  const end = nsi.indexOf("SectionEnd", start);
  return end < 0 ? "" : nsi.slice(start, end);
}

/** Every problem with how an installer script registers and removes the thenex:// link. */
function linkProblems(nsi) {
  const problems = [];
  const define = nsi.match(/^!define URLKEY "([^"]*)"$/m);
  if (!define) problems.push("no URLKEY define");
  else if (define[1] !== "Software\\Classes\\thenex") problems.push(`URLKEY is ${define[1]}`);
  const install = section(nsi, "The Nex");
  const uninstall = section(nsi, "Uninstall");
  if (!install) problems.push("no install section");
  if (!uninstall) problems.push("no uninstall section");
  const writes = [...install.matchAll(/^\s*WriteRegStr (HK\w+) "\$\{URLKEY\}([^"]*)" "([^"]*)" (.*)$/gm)].map(
    (m) => ({ hive: m[1], sub: m[2], name: m[3], value: m[4].trim() })
  );
  const hives = new Set(writes.map((w) => w.hive));
  if (hives.size !== 1) problems.push(`link written to ${hives.size} hives`);
  const hive = [...hives][0];
  const has = (sub, name, value) => writes.some((w) => w.sub === sub && w.name === name && w.value === value);
  if (!has("", "", '"URL:The Nex"')) problems.push("no URL description");
  if (!has("", "URL Protocol", '""')) problems.push("no URL Protocol value");
  if (!has("\\shell\\open\\command", "", `'"$INSTDIR\\the-nex-gui.exe" "%1"'`)) {
    problems.push("open command is not the installed the-nex-gui.exe with the quoted link");
  }
  if (!/^\s*File "\$\{SRCDIR\}\\the-nex-gui\.exe"$/m.test(install)) problems.push("the-nex-gui.exe is not installed");
  if (writes.some((w) => !/^(|\\DefaultIcon|\\shell\\open\\command)$/.test(w.sub))) problems.push("unexpected link key");
  const removes = [...uninstall.matchAll(/^\s*DeleteRegKey (HK\w+) "\$\{URLKEY\}"$/gm)].map((m) => m[1]);
  if (removes.length !== 1) problems.push(`link removed ${removes.length} times on uninstall`);
  else if (removes[0] !== hive) problems.push(`written to ${hive} but removed from ${removes[0]}`);
  if (/DeleteRegKey[^\n]*URLKEY/.test(install)) problems.push("install section deletes the link");
  return problems;
}

// The real installer script has none of these problems.
const nsi = read("packaging", "windows", "installer.nsi");
assert.deepStrictEqual(linkProblems(nsi), []);

// The checker notices broken installer scripts (so a passing run means something).
const broken = {
  "no unregister": nsi.replace(/^\s*DeleteRegKey HKLM "\$\{URLKEY\}"\n/m, ""),
  "other hive on uninstall": nsi.replace('DeleteRegKey HKLM "${URLKEY}"', 'DeleteRegKey HKCU "${URLKEY}"'),
  "no URL Protocol": nsi.replace(/^.*"URL Protocol".*\n/m, ""),
  "unquoted link": nsi.replace('the-nex-gui.exe" "%1"', 'the-nex-gui.exe" %1'),
  "other program": nsi.replace('$INSTDIR\\the-nex-gui.exe" "%1"', '$INSTDIR\\the-nex.exe" "%1"'),
  "other scheme": nsi.replace('"Software\\Classes\\thenex"', '"Software\\Classes\\thenexx"'),
  "mixed hives": nsi.replace('WriteRegStr HKLM "${URLKEY}" "URL Protocol"', 'WriteRegStr HKCU "${URLKEY}" "URL Protocol"'),
  "empty file": "",
};
for (const [name, text] of Object.entries(broken)) {
  assert.notStrictEqual(text, nsi, `${name}: the mutation applied`);
  assert.ok(linkProblems(text).length > 0, `${name}: caught`);
}

// The app allows thenex://open, the website's button uses it and the Mac bundle claims "thenex".
const rust = read("crates", "the-nex-gui", "src", "deeplink.rs");
const pages = rust.match(/const LINK_PAGES: &\[&str\] = &\[([^\]]*)\];/);
assert.ok(pages, "deeplink.rs lists its pages");
const allowed = [...pages[1].matchAll(/"([a-z]+)"/g)].map((m) => m[1]);
assert.ok(allowed.includes("open"), "thenex://open is allowed");
assert.ok(allowed.length <= 6 && allowed.every((p) => /^[a-z]+$/.test(p)), "a short fixed list of plain names");
assert.ok(rust.includes('const LINK_PREFIX: &str = "thenex://";'));
assert.ok(/href="thenex:\/\/open"/.test(read("web", "index.html")), "the website's button is thenex://open");
assert.ok(/<key>CFBundleURLSchemes<\/key>\s*<array>\s*<string>thenex<\/string>/.test(read("packaging", "macos", "Info.plist")));

// The desktop app checks the link before anything else starts, and listens once it is built.
const main = read("crates", "the-nex-gui", "src", "main.rs");
const early = main.indexOf("deeplink::handled_before_start()");
assert.ok(early > 0 && early < main.indexOf("admin::relaunch_if_wanted()"), "link check runs first");
const listen = main.indexOf("deeplink::listen(app.handle().clone())");
assert.ok(listen > main.indexOf(".build(tauri::generate_context!())") && listen < main.indexOf("app.run("));

console.log("deeplink: all checks passed");
