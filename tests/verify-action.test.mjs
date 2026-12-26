// Tests for QSG Verify — Offline SHA-256 Checksum Verifier (GitHub Action)
// Copyright (c) 2026 Quorum Seal Group. MIT License.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, symlinkSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const entry = path.join(here, "..", "src", "index.mjs");

const sha256 = (data) => createHash("sha256").update(data).digest("hex");

function fixture() {
  const root = mkdtempSync(path.join(tmpdir(), "qsg-verify-action-"));
  const base = path.join(root, "release");
  const outside = path.join(root, "outside");
  mkdirSync(base);
  mkdirSync(outside);
  writeFileSync(path.join(base, "app.zip"), "release payload v1\n");
  writeFileSync(path.join(base, "notes.txt"), "release notes\n");
  mkdirSync(path.join(base, "models"));
  writeFileSync(path.join(base, "models", "weights.bin"), Buffer.from([0, 1, 2, 3, 255]));
  writeFileSync(path.join(outside, "secret.txt"), "outside base-dir\n");
  const output = path.join(root, "github_output.txt");
  const summary = path.join(root, "github_summary.md");
  writeFileSync(output, "");
  writeFileSync(summary, "");
  return { root, base, outside, output, summary };
}

function run(fx, inputs, { cwd } = {}) {
  const env = { ...process.env, GITHUB_OUTPUT: fx.output, GITHUB_STEP_SUMMARY: fx.summary };
  for (const k of Object.keys(env)) if (k.startsWith("INPUT_")) delete env[k];
  for (const [k, v] of Object.entries(inputs)) env["INPUT_" + k.toUpperCase()] = v;
  const res = spawnSync(process.execPath, [entry], { cwd: cwd ?? fx.base, env, encoding: "utf8" });
  return { code: res.status, stdout: res.stdout, stderr: res.stderr, outputs: parseOutputs(readFileSync(fx.output, "utf8")), summary: readFileSync(fx.summary, "utf8") };
}

function parseOutputs(text) {
  const out = {};
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;
    const heredoc = /^([^=<]+)<<(.+)$/.exec(line);
    if (heredoc) {
      const buf = [];
      i++;
      while (i < lines.length && lines[i] !== heredoc[2]) buf.push(lines[i++]);
      out[heredoc[1]] = buf.join("\n");
      continue;
    }
    const eq = line.indexOf("=");
    out[line.slice(0, eq)] = line.slice(eq + 1);
  }
  return out;
}

// Windows runners without symlink privileges cannot create symlinks; skip those cases there.
function trySymlink(target, linkPath, type) {
  try {
    symlinkSync(target, linkPath, type);
    return true;
  } catch (err) {
    if (err && (err.code === "EPERM" || err.code === "ENOSYS")) return false;
    throw err;
  }
}

function cleanup(fx) {
  rmSync(fx.root, { recursive: true, force: true });
}

test("valid single file verifies", () => {
  const fx = fixture();
  try {
    const r = run(fx, { file: "app.zip", "expected-sha256": sha256("release payload v1\n") });
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.equal(r.outputs.verdict, "VERIFIED");
    assert.equal(r.outputs["verified-count"], "1");
    assert.equal(r.outputs["failed-count"], "0");
  } finally { cleanup(fx); }
});

test("uppercase expected digest is accepted", () => {
  const fx = fixture();
  try {
    const r = run(fx, { file: "app.zip", "expected-sha256": sha256("release payload v1\n").toUpperCase() });
    assert.equal(r.code, 0);
    assert.equal(r.outputs.verdict, "VERIFIED");
  } finally { cleanup(fx); }
});

test("tampered single file fails closed", () => {
  const fx = fixture();
  try {
    writeFileSync(path.join(fx.base, "app.zip"), "release payload v1 (tampered)\n");
    const r = run(fx, { file: "app.zip", "expected-sha256": sha256("release payload v1\n") });
    assert.equal(r.code, 1);
    assert.equal(r.outputs.verdict, "TAMPER");
    assert.equal(r.outputs["failed-count"], "1");
    assert.equal(JSON.parse(r.outputs["json-report"]).results[0].status, "MISMATCH");
  } finally { cleanup(fx); }
});

test("tampered single file with fail-on-mismatch=false reports TAMPER but exits 0", () => {
  const fx = fixture();
  try {
    const r = run(fx, { file: "app.zip", "expected-sha256": "0".repeat(64), "fail-on-mismatch": "false" });
    assert.equal(r.code, 0);
    assert.equal(r.outputs.verdict, "TAMPER");
  } finally { cleanup(fx); }
});

test("valid manifest (text and binary forms, comments, CRLF) verifies", () => {
  const fx = fixture();
  try {
    const manifest = [
      "# release checksums",
      `${sha256("release payload v1\n")}  app.zip`,
      `${sha256("release notes\n")} *notes.txt`,
      "",
      `${sha256(Buffer.from([0, 1, 2, 3, 255]))}  models/weights.bin`,
      "",
    ].join("\r\n");
    writeFileSync(path.join(fx.base, "SHA256SUMS.txt"), manifest);
    const r = run(fx, { manifest: "SHA256SUMS.txt" });
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.equal(r.outputs.verdict, "VERIFIED");
    assert.equal(r.outputs["verified-count"], "3");
  } finally { cleanup(fx); }
});

test("manifest resolves paths from base-dir", () => {
  const fx = fixture();
  try {
    writeFileSync(path.join(fx.root, "CHECKSUMS.txt"), `${sha256("release notes\n")}  notes.txt\n`);
    const r = run(fx, { manifest: "CHECKSUMS.txt", "base-dir": "release" }, { cwd: fx.root });
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.equal(r.outputs.verdict, "VERIFIED");
  } finally { cleanup(fx); }
});

test("tampered manifest file fails closed", () => {
  const fx = fixture();
  try {
    writeFileSync(path.join(fx.base, "notes.txt"), "release notes (edited)\n");
    writeFileSync(path.join(fx.base, "SHA256SUMS.txt"), `${sha256("release payload v1\n")}  app.zip\n${sha256("release notes\n")}  notes.txt\n`);
    const r = run(fx, { manifest: "SHA256SUMS.txt" });
    assert.equal(r.code, 1);
    assert.equal(r.outputs.verdict, "TAMPER");
    assert.equal(r.outputs["verified-count"], "1");
    assert.equal(r.outputs["failed-count"], "1");
  } finally { cleanup(fx); }
});

test("missing file fails closed", () => {
  const fx = fixture();
  try {
    writeFileSync(path.join(fx.base, "SHA256SUMS.txt"), `${sha256("release payload v1\n")}  app.zip\n${"a".repeat(64)}  gone.bin\n`);
    const r = run(fx, { manifest: "SHA256SUMS.txt" });
    assert.equal(r.code, 1);
    assert.equal(r.outputs.verdict, "TAMPER");
    assert.equal(JSON.parse(r.outputs["json-report"]).results[1].status, "MISSING");
  } finally { cleanup(fx); }
});

test("path traversal (../) is rejected", () => {
  const fx = fixture();
  try {
    writeFileSync(path.join(fx.base, "SHA256SUMS.txt"), `${sha256("outside base-dir\n")}  ../outside/secret.txt\n${sha256("x")}  ../etc/passwd\n`);
    const r = run(fx, { manifest: "SHA256SUMS.txt" });
    assert.equal(r.code, 1);
    assert.equal(r.outputs.verdict, "TAMPER");
    const report = JSON.parse(r.outputs["json-report"]);
    assert.equal(report.verifiedCount, 0);
    for (const res of report.results) assert.equal(res.status, "REJECTED");
  } finally { cleanup(fx); }
});

test("absolute path in manifest is rejected", () => {
  const fx = fixture();
  try {
    writeFileSync(path.join(fx.base, "SHA256SUMS.txt"), `${sha256("outside base-dir\n")}  ${path.join(fx.outside, "secret.txt")}\n`);
    const r = run(fx, { manifest: "SHA256SUMS.txt" });
    assert.equal(r.code, 1);
    assert.equal(JSON.parse(r.outputs["json-report"]).results[0].status, "REJECTED");
  } finally { cleanup(fx); }
});

test("single file outside base-dir is rejected", () => {
  const fx = fixture();
  try {
    const r = run(fx, { file: "../outside/secret.txt", "expected-sha256": sha256("outside base-dir\n") });
    assert.equal(r.code, 1);
    assert.equal(r.outputs.verdict, "TAMPER");
  } finally { cleanup(fx); }
});

test("symlink escape is rejected", (t) => {
  const fx = fixture();
  try {
    if (!trySymlink(path.join(fx.outside, "secret.txt"), path.join(fx.base, "link.txt"), "file")) return t.skip("symlinks not permitted");
    if (!trySymlink(fx.outside, path.join(fx.base, "linkdir"), "junction")) return t.skip("symlinks not permitted");
    writeFileSync(path.join(fx.base, "SHA256SUMS.txt"), `${sha256("outside base-dir\n")}  link.txt\n${sha256("outside base-dir\n")}  linkdir/secret.txt\n`);
    const r = run(fx, { manifest: "SHA256SUMS.txt" });
    assert.equal(r.code, 1);
    assert.equal(r.outputs.verdict, "TAMPER");
    const report = JSON.parse(r.outputs["json-report"]);
    assert.equal(report.verifiedCount, 0);
    for (const res of report.results) {
      assert.equal(res.status, "REJECTED");
      assert.match(res.reason, /symlink escapes/);
    }
  } finally { cleanup(fx); }
});

test("symlink that stays inside base-dir is allowed", (t) => {
  const fx = fixture();
  try {
    if (!trySymlink(path.join(fx.base, "notes.txt"), path.join(fx.base, "inside-link.txt"), "file")) return t.skip("symlinks not permitted");
    writeFileSync(path.join(fx.base, "SHA256SUMS.txt"), `${sha256("release notes\n")}  inside-link.txt\n`);
    const r = run(fx, { manifest: "SHA256SUMS.txt" });
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.equal(r.outputs.verdict, "VERIFIED");
  } finally { cleanup(fx); }
});

test("malformed manifest line fails closed", () => {
  const fx = fixture();
  try {
    writeFileSync(path.join(fx.base, "SHA256SUMS.txt"), `${sha256("release payload v1\n")}  app.zip\nnot-a-checksum notes.txt\n${sha256("release notes\n")} notes.txt\n`);
    const r = run(fx, { manifest: "SHA256SUMS.txt" });
    assert.equal(r.code, 1);
    assert.equal(r.outputs.verdict, "TAMPER");
    const rejected = JSON.parse(r.outputs["json-report"]).results.filter((x) => x.status === "REJECTED");
    assert.equal(rejected.length, 2);
  } finally { cleanup(fx); }
});

test("empty manifest fails closed", () => {
  const fx = fixture();
  try {
    writeFileSync(path.join(fx.base, "SHA256SUMS.txt"), "# nothing here\n\n");
    const r = run(fx, { manifest: "SHA256SUMS.txt" });
    assert.equal(r.code, 1);
    assert.equal(r.outputs.verdict, "TAMPER");
  } finally { cleanup(fx); }
});

test("duplicate manifest entries fail closed", () => {
  const fx = fixture();
  try {
    const d = sha256("release payload v1\n");
    writeFileSync(path.join(fx.base, "SHA256SUMS.txt"), `${d}  app.zip\n${d} *./app.zip\n`);
    const r = run(fx, { manifest: "SHA256SUMS.txt" });
    assert.equal(r.code, 1);
    assert.equal(r.outputs.verdict, "TAMPER");
    assert.ok(JSON.parse(r.outputs["json-report"]).results.some((x) => /duplicate/.test(x.reason)));
  } finally { cleanup(fx); }
});

test("no inputs fails closed", () => {
  const fx = fixture();
  try {
    const r = run(fx, {});
    assert.equal(r.code, 1);
    assert.equal(r.outputs.verdict, "TAMPER");
  } finally { cleanup(fx); }
});

test("invalid expected-sha256 fails closed", () => {
  const fx = fixture();
  try {
    const r = run(fx, { file: "app.zip", "expected-sha256": "abc123" });
    assert.equal(r.code, 1);
    assert.equal(r.outputs.verdict, "TAMPER");
  } finally { cleanup(fx); }
});

test("GITHUB_OUTPUT and GITHUB_STEP_SUMMARY are generated", () => {
  const fx = fixture();
  try {
    writeFileSync(path.join(fx.base, "SHA256SUMS.txt"), `${sha256("release payload v1\n")}  app.zip\n${sha256("release notes\n")}  notes.txt\n`);
    const ok = run(fx, { manifest: "SHA256SUMS.txt" });
    assert.equal(ok.code, 0);
    assert.deepEqual(Object.keys(ok.outputs).sort(), ["failed-count", "json-report", "verdict", "verified-count"]);
    const report = JSON.parse(ok.outputs["json-report"]);
    assert.equal(report.verdict, "VERIFIED");
    assert.equal(report.results.length, 2);
    assert.match(ok.summary, /QSG Verify — VERIFIED/);
    assert.match(ok.summary, /\| ✅ VERIFIED \| `app\.zip`/);

    writeFileSync(fx.output, "");
    writeFileSync(fx.summary, "");
    writeFileSync(path.join(fx.base, "notes.txt"), "changed\n");
    const bad = run(fx, { manifest: "SHA256SUMS.txt" });
    assert.equal(bad.code, 1);
    assert.equal(bad.outputs.verdict, "TAMPER");
    assert.match(bad.summary, /QSG Verify — TAMPER/);
    assert.match(bad.summary, /MISMATCH/);
  } finally { cleanup(fx); }
});

test("runs without GITHUB_OUTPUT or GITHUB_STEP_SUMMARY set", () => {
  const fx = fixture();
  try {
    const env = { ...process.env };
    delete env.GITHUB_OUTPUT;
    delete env.GITHUB_STEP_SUMMARY;
    for (const k of Object.keys(env)) if (k.startsWith("INPUT_")) delete env[k];
    env.INPUT_FILE = "app.zip";
    env["INPUT_EXPECTED-SHA256"] = sha256("release payload v1\n");
    const res = spawnSync(process.execPath, [entry], { cwd: fx.base, env, encoding: "utf8" });
    assert.equal(res.status, 0, res.stdout + res.stderr);
    assert.match(res.stdout, /RESULT    VERIFIED/);
  } finally { cleanup(fx); }
});
