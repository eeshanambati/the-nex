#!/usr/bin/env node
// Tests for shipping NexWard and The Nex as one release: every place that states the product
// version agrees with the workspace Cargo.toml, NexWard's Windows installer stays per-user (no
// administrator, nothing written for the whole computer), CI uploads every installer the release
// job attaches, the release notes make no promise NexWard cannot keep, and the 3D models name
// their sensor dots exactly as the viewer looks for them (Sensor_0..Sensor_2).
// Reads the files as text or bytes: nothing is run, nothing is written.
// Run: node scripts/test_nexward_packaging.js  (exit 1 on failure)
"use strict";
const assert = require("assert");
const fs = require("fs");
const path = require("path");

const root = path.join(__dirname, "..");
const read = (rel) => fs.readFileSync(path.join(root, rel), "utf8").replace(/\r\n/g, "\n");

// One version everywhere.
const cargo = read("Cargo.toml");
const version = (cargo.match(/^\[workspace\.package\][^[]*?^version = "([^"]+)"/m) || [])[1];
assert.ok(/^\d+\.\d+\.\d+$/.test(version || ""), "workspace version found in Cargo.toml");
for (const conf of ["crates/the-nex-gui/tauri.conf.json", "crates/nexward-gui/tauri.conf.json"]) {
  assert.strictEqual(JSON.parse(read(conf)).version, version, `${conf} version`);
}
const plist = read("packaging/macos/Info.plist");
assert.strictEqual((plist.match(/<key>CFBundleShortVersionString<\/key>\s*<string>([^<]+)<\/string>/) || [])[1], version, "Info.plist version");
for (const nsi of ["packaging/windows/installer.nsi", "packaging/windows/nexward.nsi"]) {
  assert.strictEqual((read(nsi).match(/!define VERSION "([^"]+)"/) || [])[1], version, `${nsi} default version`);
}
assert.ok(fs.existsSync(path.join(root, `release-notes/v${version}.md`)), `release-notes/v${version}.md exists`);

// NexWard's Windows installer: for this account only.
const nsi = read("packaging/windows/nexward.nsi");
const code = nsi.split("\n").filter((line) => !/^\s*;/.test(line)).join("\n");
assert.ok(/^RequestExecutionLevel user$/m.test(code), "no administrator prompt");
assert.ok(/^InstallDir "\$LOCALAPPDATA\\Programs\\NexWard"$/m.test(code), "installs under %LOCALAPPDATA%\\Programs\\NexWard");
assert.ok(!/\b(WriteReg\w*|DeleteReg\w*)\s+HKLM\b/.test(code), "never writes the whole computer's registry");
assert.ok(!/SetShellVarContext all/.test(code), "Start menu and folders of this account only");
assert.ok(/!define EXE "NexWard\.exe"/.test(code) && /File "\/oname=\$\{EXE\}" "\$\{SRCDIR\}\\nexward-gui\.exe"/.test(code), "installed as NexWard.exe");
assert.ok(/CreateShortcut "\$SMPROGRAMS\\NexWard\.lnk" "\$INSTDIR\\\$\{EXE\}"/.test(code), "Start menu shortcut NexWard");
assert.ok(/Delete "\$SMPROGRAMS\\NexWard\.lnk"/.test(code), "uninstall removes the shortcut");
assert.ok(/WriteRegStr HKCU "\$\{UNINSTKEY\}" "UninstallString"/.test(code) && /DeleteRegKey HKCU "\$\{UNINSTKEY\}"/.test(code), "Apps & Features entry added and removed");
assert.ok(!/NSISdl|inetc|INetC|http:\/\/|https:\/\//.test(code), "downloads nothing");
assert.ok(/does not contact emergency services/.test(code), "finish page says what it does not do");

// CI: every file the release attaches is uploaded under the folder name the release job uses.
const ci = read(".github/workflows/ci.yml");
const release = ci.slice(ci.indexOf("gh release create"));
for (const [artifact, file, source] of [
  ["TheNexSetup-windows-x64", "TheNexSetup.exe", "target/TheNexSetup.exe"],
  ["the-nex-macos", "TheNex.pkg", "target/macos/TheNex.pkg"],
  ["the-nex-macos", "TheNex.dmg", "target/macos/TheNex.dmg"],
  ["NexWardSetup-windows-x64", "NexWardSetup.exe", "target/NexWardSetup.exe"],
  ["nexward-macos", "NexWard.dmg", "target/macos/NexWard.dmg"],
]) {
  assert.ok(release.includes(`dist/${artifact}/${file}`), `release attaches ${file}`);
  const upload = new RegExp(`name: ${artifact}\\n\\s+path: (?:\\|\\n(?:\\s+\\S+\\n)*?\\s+)?${source.replace(/\./g, "\\.")}\\n`);
  assert.ok(upload.test(ci), `artifact ${artifact} uploads ${source}`);
}
assert.ok(/name: nexward-windows-x64\n/.test(ci), "the bare NexWard programs are still uploaded");
assert.ok(/makensis[^\n]*packaging\\windows\\nexward\.nsi/.test(ci), "CI builds NexWardSetup.exe");
assert.ok(/bash packaging\/macos\/build_nexward_dmg\.sh/.test(ci), "CI builds NexWard.dmg");

// Release notes: plain promises only.
const notes = read(`release-notes/v${version}.md`);
assert.ok(/does not\s+contact emergency services/.test(notes), "says NexWard does not contact emergency services");
assert.ok(/call your\s+local emergency number/.test(notes), "says what to do in an emergency");
// Each of these may only appear in a sentence (or list item) that says no, not or never.
const negated = (index) => {
  const start = Math.max(notes.lastIndexOf(".", index), notes.lastIndexOf("\n-", index), 0);
  return /\b(no|not|never|cannot)\b/i.test(notes.slice(start, index));
};
for (const claim of [/guarantee/gi, /\b911\b/g, /help is on the way/gi, /military[- ]grade/gi, /untraceable/gi, /\bGPS\b/g, /Bluetooth/gi, /police/gi]) {
  for (const hit of notes.matchAll(claim)) assert.ok(negated(hit.index), `release notes promise "${hit[0]}"`);
}

// The 3D models: three.js drops "." from node names (Sensor_0.001 -> Sensor_0001), and the viewer
// (ui/nexward/wearable3d.js) lights only single meshes named exactly Sensor_<digit>.
const viewer = read("ui/nexward/wearable3d.js");
// The viewer may also accept the sanitized "Sensor_0001" form; either way it must look for Sensor_<digit> meshes.
const sensorRegex = /\/\^Sensor_\??\(\\d\)[^/]*\$\/\.exec\(node\.name\)/;
assert.ok(sensorRegex.test(viewer) && viewer.includes("node.isMesh"), "viewer still looks for Sensor_<digit> meshes");
const sanitize = (name) => name.replace(/\s/g, "_").replace(/[[\].:/]/g, "");
function glbJson(rel) {
  const bytes = fs.readFileSync(path.join(root, rel));
  assert.strictEqual(bytes.toString("latin1", 0, 4), "glTF", `${rel} is a GLB`);
  assert.strictEqual(bytes.readUInt32LE(8), bytes.length, `${rel} length header`);
  const length = bytes.readUInt32LE(12);
  assert.strictEqual(bytes.toString("latin1", 16, 20), "JSON", `${rel} starts with its JSON chunk`);
  return JSON.parse(bytes.toString("utf8", 20, 20 + length));
}
for (const model of ["ring", "bracelet", "clothing_tag"]) {
  const gltf = glbJson(`ui/nexward/models/${model}.glb`);
  const found = [];
  for (const node of gltf.nodes || []) {
    const name = node.name || "";
    assert.ok(!/^Sensor_\d+\.\d+$/.test(name), `${model}: ${name} has a Blender copy suffix`);
    const match = /^Sensor_(\d)$/.exec(sanitize(name));
    if (!match) continue;
    assert.strictEqual(name, `Sensor_${match[1]}`, `${model}: sensor node named exactly`);
    assert.ok(node.mesh !== undefined && gltf.meshes[node.mesh].primitives.length === 1, `${model}: ${name} loads as one mesh`);
    found.push(Number(match[1]));
  }
  assert.deepStrictEqual(found.sort(), [0, 1, 2], `${model}: exactly Sensor_0, Sensor_1 and Sensor_2`);
  assert.ok(!/AegisMesh/i.test(JSON.stringify(gltf.asset || {})), `${model}: no old name in the file`);
}

console.log("test_nexward_packaging: all passed");
