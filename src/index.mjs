#!/usr/bin/env node
// QSG Verify — Offline SHA-256 Checksum Verifier (GitHub Action)
// Copyright (c) 2026 Quorum Seal Group. MIT License.
// Zero dependencies: Node.js built-ins only. No network calls, no telemetry.

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  lstatSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  statSync,
} from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

export const ACTION_VERSION = "1.0.0";

// GNU coreutils form: <64-hex> <space> <space|*> <filename>
const GNU_LINE = /^([0-9a-fA-F]{64}) ([ *])(.+)$/;
const HEX64 = /^[0-9a-fA-F]{64}$/;
const MAX_MANIFEST_BYTES = 16 * 1024 * 1024;
const MAX_MANIFEST_ENTRIES = 100000;

class InputError extends Error {}

function getInput(name, env) {
  const upper = name.replace(/ /g, "_").toUpperCase();
  const underscored = name.replace(/[ -]/g, "_").toUpperCase();
  const raw = env["INPUT_" + upper] ?? env["INPUT_" + underscored] ?? "";
  return String(raw).trim();
}

function parseBool(value, fallback) {
  if (value === "") return fallback;
  const v = value.toLowerCase();
  if (["true", "1", "yes", "on"].includes(v)) return true;
  if (["false", "0", "no", "off"].includes(v)) return false;
  throw new InputError("fail-on-mismatch must be true or false");
}

function isWithin(baseReal, candidate) {
  const rel = path.relative(baseReal, candidate);
  return rel === "" || (rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel));
}

function looksAbsolute(p) {
  return path.isAbsolute(p) || p.startsWith("/") || p.startsWith("\\") || /^[a-zA-Z]:[\\/]/.test(p);
}

function hasDotDot(p) {
  return p.split(/[\\/]+/).some((seg) => seg === "..");
}

function sha256File(filePath) {
  const hash = createHash("sha256");
  const fd = openSync(filePath, "r");
  try {
    const buf = Buffer.allocUnsafe(1024 * 1024);
    let n;
    while ((n = readSync(fd, buf, 0, buf.length, null)) > 0) hash.update(buf.subarray(0, n));
  } finally {
    closeSync(fd);
  }
  return hash.digest();
}

function digestsEqual(expectedHex, actualBuf) {
  const expected = Buffer.from(expectedHex.toLowerCase(), "hex");
  if (expected.length !== 32 || actualBuf.length !== 32) return false;
  return timingSafeEqual(expected, actualBuf);
}

/**
 * Confine a path to base-dir. Manifest paths must be relative; the single-file
 * input may be absolute only if it resolves inside base-dir.
 */
function resolveSafely(baseReal, inputPath, { allowAbsolute }) {
  if (inputPath.includes("\0")) return { ok: false, status: "REJECTED", reason: "path contains a NUL byte" };
  const absolute = looksAbsolute(inputPath);
  if (absolute && !allowAbsolute) return { ok: false, status: "REJECTED", reason: "absolute paths are not allowed in manifests" };
  if (hasDotDot(inputPath)) return { ok: false, status: "REJECTED", reason: "path traversal ('..') is not allowed" };

  const joined = absolute ? path.resolve(inputPath) : path.resolve(baseReal, inputPath);
  if (!isWithin(baseReal, joined)) return { ok: false, status: "REJECTED", reason: "path is outside base-dir" };

  let lst;
  let viaSymlink = false;
  try {
    lst = lstatSync(joined);
    // Detect symlinked parent directories (lstat only inspects the final component).
    const relParts = path.relative(baseReal, joined).split(path.sep).filter(Boolean);
    let cursor = baseReal;
    for (const part of relParts) {
      cursor = path.join(cursor, part);
      try {
        if (lstatSync(cursor).isSymbolicLink()) viaSymlink = true;
      } catch {
        break;
      }
    }
  } catch {
    return { ok: false, status: "MISSING", reason: "file not found" };
  }
  let real;
  try {
    real = realpathSync(joined);
  } catch {
    return { ok: false, status: "MISSING", reason: "file not found (broken symlink)" };
  }
  if (!isWithin(baseReal, real)) {
    return {
      ok: false,
      status: "REJECTED",
      reason: lst.isSymbolicLink() || viaSymlink ? "symlink escapes base-dir" : "path resolves outside base-dir",
    };
  }
  let st;
  try {
    st = statSync(real);
  } catch {
    return { ok: false, status: "MISSING", reason: "file not found" };
  }
  if (!st.isFile()) return { ok: false, status: "REJECTED", reason: "not a regular file" };
  return { ok: true, real };
}

function checkOne(baseReal, label, inputPath, expectedHex, opts) {
  const expected = expectedHex.toLowerCase();
  const r = resolveSafely(baseReal, inputPath, opts);
  if (!r.ok) return { path: label, status: r.status, expectedSha256: expected, actualSha256: null, reason: r.reason };
  let actual;
  try {
    actual = sha256File(r.real);
  } catch {
    return { path: label, status: "REJECTED", expectedSha256: expected, actualSha256: null, reason: "unreadable file" };
  }
  const match = digestsEqual(expected, actual);
  return {
    path: label,
    status: match ? "VERIFIED" : "MISMATCH",
    expectedSha256: expected,
    actualSha256: actual.toString("hex"),
    ...(match ? {} : { reason: "SHA-256 digest does not match" }),
  };
}

export function parseManifest(text) {
  const entries = [];
  const errors = [];
  const seen = new Map();
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  lines.forEach((line, idx) => {
    const lineNo = idx + 1;
    if (line.trim() === "" || /^\s*#/.test(line)) return;
    const m = GNU_LINE.exec(line);
    if (!m || m[3].trim() === "") {
      errors.push({ line: lineNo, reason: "malformed manifest line" });
      return;
    }
    let name = m[3];
    if (name.startsWith("\\")) {
      // GNU escaped-filename form.
      name = name.slice(1).replace(/\\n/g, "\n").replace(/\\\\/g, "\\");
    }
    const key = path.posix.normalize(name.replace(/\\/g, "/"));
    if (seen.has(key)) {
      errors.push({ line: lineNo, reason: "duplicate manifest entry (first listed on line " + seen.get(key) + ")" });
      return;
    }
    seen.set(key, lineNo);
    entries.push({ line: lineNo, digest: m[1].toLowerCase(), path: name });
  });
  return { entries, errors };
}

export function runVerification(env = process.env, cwd = process.cwd()) {
  const manifestInput = getInput("manifest", env);
  const fileInput = getInput("file", env);
  const expectedInput = getInput("expected-sha256", env);
  const baseDirInput = getInput("base-dir", env) || ".";
  const failOnMismatch = parseBool(getInput("fail-on-mismatch", env), true);

  const results = [];
  const errors = [];

  if (!manifestInput && !fileInput) errors.push("Provide 'manifest' and/or 'file' with 'expected-sha256'.");
  if (fileInput && !expectedInput) errors.push("'file' requires 'expected-sha256'.");
  if (!fileInput && expectedInput) errors.push("'expected-sha256' requires 'file'.");
  if (expectedInput && !HEX64.test(expectedInput)) errors.push("'expected-sha256' must be a 64-character hex SHA-256 digest.");

  let baseReal = null;
  try {
    baseReal = realpathSync(path.resolve(cwd, baseDirInput));
    if (!statSync(baseReal).isDirectory()) {
      errors.push("base-dir is not a directory: " + baseDirInput);
      baseReal = null;
    }
  } catch {
    errors.push("base-dir not found: " + baseDirInput);
  }

  if (errors.length === 0 && baseReal) {
    if (fileInput) {
      results.push(checkOne(baseReal, fileInput, fileInput, expectedInput, { allowAbsolute: true }));
    }

    if (manifestInput) {
      const manifestAbs = path.isAbsolute(manifestInput) ? manifestInput : path.resolve(cwd, manifestInput);
      let text = null;
      try {
        const st = statSync(manifestAbs);
        if (!st.isFile()) errors.push("manifest is not a regular file: " + manifestInput);
        else if (st.size > MAX_MANIFEST_BYTES) errors.push("manifest is too large");
        else text = readFileSync(manifestAbs, "utf8");
      } catch {
        errors.push("manifest not found: " + manifestInput);
      }
      if (text !== null) {
        const parsed = parseManifest(text);
        if (parsed.entries.length + parsed.errors.length === 0) errors.push("manifest is empty (no checksum entries)");
        if (parsed.entries.length > MAX_MANIFEST_ENTRIES) errors.push("manifest has too many entries");
        for (const e of parsed.errors) {
          results.push({ path: null, line: e.line, status: "REJECTED", expectedSha256: null, actualSha256: null, reason: e.reason });
        }
        if (parsed.entries.length <= MAX_MANIFEST_ENTRIES) {
          for (const e of parsed.entries) {
            const r = checkOne(baseReal, e.path, e.path, e.digest, { allowAbsolute: false });
            results.push({ ...r, line: e.line });
          }
        }
      }
    }
  }

  const verifiedCount = results.filter((r) => r.status === "VERIFIED").length;
  const failedCount = results.filter((r) => r.status !== "VERIFIED").length + errors.length;
  const verdict = errors.length === 0 && failedCount === 0 && verifiedCount > 0 ? "VERIFIED" : "TAMPER";

  const report = {
    tool: "qsg-verify-action",
    version: ACTION_VERSION,
    algorithm: "SHA-256",
    verdict,
    verifiedCount,
    failedCount,
    baseDir: baseDirInput,
    errors,
    results,
  };
  return { verdict, verifiedCount, failedCount, report, failOnMismatch };
}

function escapeData(s) {
  return String(s).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}

function escapeMd(s) {
  return String(s ?? "").replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/`/g, "'").replace(/[\r\n]/g, " ");
}

export function writeOutputs(env, outcome) {
  if (!env.GITHUB_OUTPUT) return;
  const delim = "qsg_" + randomBytes(12).toString("hex");
  const json = JSON.stringify(outcome.report);
  const body =
    "verdict=" + outcome.verdict + "\n" +
    "verified-count=" + outcome.verifiedCount + "\n" +
    "failed-count=" + outcome.failedCount + "\n" +
    "json-report<<" + delim + "\n" + json + "\n" + delim + "\n";
  appendFileSync(env.GITHUB_OUTPUT, body, "utf8");
}

export function writeSummary(env, outcome) {
  if (!env.GITHUB_STEP_SUMMARY) return;
  const { report } = outcome;
  const icon = outcome.verdict === "VERIFIED" ? "✅" : "❌";
  const lines = [];
  lines.push("## " + icon + " QSG Verify — " + outcome.verdict);
  lines.push("");
  lines.push("Offline SHA-256 verification · verified: **" + outcome.verifiedCount + "** · failed: **" + outcome.failedCount + "**");
  lines.push("");
  if (report.errors.length) {
    lines.push("**Errors**");
    lines.push("");
    for (const e of report.errors) lines.push("- " + escapeMd(e));
    lines.push("");
  }
  if (report.results.length) {
    lines.push("| Status | Path | Line | Detail |");
    lines.push("| --- | --- | --- | --- |");
    for (const r of report.results) {
      const mark = r.status === "VERIFIED" ? "✅ VERIFIED" : "❌ " + r.status;
      lines.push("| " + mark + " | " + (r.path === null ? "—" : "`" + escapeMd(r.path) + "`") + " | " + (r.line ?? "—") + " | " + escapeMd(r.reason ?? "digest matched") + " |");
    }
    lines.push("");
  }
  lines.push("<sub>Scope: offline SHA-256 file and checksum-list verification. Zero network calls, zero telemetry. Hybrid post-quantum signing: [QSG SealSign](https://quorumsealgroup.com/sealsign/).</sub>");
  lines.push("");
  appendFileSync(env.GITHUB_STEP_SUMMARY, lines.join("\n"), "utf8");
}

function printLog(outcome) {
  for (const e of outcome.report.errors) console.log("::error::" + escapeData("QSG Verify: " + e));
  for (const r of outcome.report.results) {
    const where = r.path === null ? "manifest line " + r.line : r.path;
    if (r.status === "VERIFIED") {
      console.log("VERIFIED  " + where);
    } else {
      console.log("::error::" + escapeData("QSG Verify: " + r.status + "  " + where + " — " + (r.reason ?? "")));
      if (r.status === "MISMATCH") {
        console.log("  expected  " + r.expectedSha256);
        console.log("  actual    " + r.actualSha256);
      }
    }
  }
  console.log("RESULT    " + outcome.verdict + " (" + outcome.verifiedCount + " verified, " + outcome.failedCount + " failed)");
}

export function main(env = process.env, cwd = process.cwd()) {
  let outcome;
  try {
    outcome = runVerification(env, cwd);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    outcome = {
      verdict: "TAMPER",
      verifiedCount: 0,
      failedCount: 1,
      failOnMismatch: true,
      report: { tool: "qsg-verify-action", version: ACTION_VERSION, algorithm: "SHA-256", verdict: "TAMPER", verifiedCount: 0, failedCount: 1, baseDir: null, errors: [message], results: [] },
    };
  }
  try {
    writeOutputs(env, outcome);
    writeSummary(env, outcome);
  } catch (err) {
    console.log("::warning::" + escapeData("QSG Verify: could not write outputs or summary: " + (err instanceof Error ? err.message : String(err))));
  }
  printLog(outcome);
  if (outcome.verdict !== "VERIFIED" && outcome.failOnMismatch) return 1;
  return 0;
}

const invokedDirectly = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (invokedDirectly) {
  process.exitCode = main();
}
