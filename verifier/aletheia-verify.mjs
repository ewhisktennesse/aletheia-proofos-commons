#!/usr/bin/env node
// Aletheia ProofOS v22 — offline evidence verifier (command line). Product version: see ./product-version.mjs (generated from package.json).
//
// Needs only Node.js 22 or later (tested on 22.23.5 and 24.22.3). No npm install, no network, no access to the Aletheia server.
//
//   node aletheia-verify.mjs <evidence-package.json> --trusted-keys <trusted-keys.json>
//   node aletheia-verify.mjs <evidence-package.json> --fingerprint <sha256-hex-of-public-key>
//   node aletheia-verify.mjs <evidence-package.json> --allow-embedded-keys   (consistency only; NOT authenticity)
//   node aletheia-verify.mjs reveal <reveal.json> --profile <name> [--package <package.json>]
//                            (--trusted-keys <file> | --fingerprint <hex> | --allow-embedded-keys)   (RFC-071)
//
// Options: --json (machine-readable report), --no-replay (skip deterministic decision replay)
//   --fail-closed: treat every warning as a failure (exit 1 / valid=false). Warnings are the
//   trust gaps the default mode tolerates for legacy packages — an unbound or missing
//   revocation list, an unpinned or self-asserted timestamp authority, a missing transparency
//   log entry or system chain, trust taken from the package itself. The synthetic-data notice
//   is a content classification, not a verification gap, and stays a warning in both modes.
//   --tsa-root-fingerprint <hex> pins the TSA root certificate (SHA-256 of the DER) out of band
//   for CMS SignedData timestamp tokens; without it a CMS token's chain is verified for internal
//   consistency only and the verifier warns that the root is unpinned.
//   --revocation-list <file> supplies a current external revocation list; it is UNIONED with
//   the embedded list (v22, D1) — it never replaces it, so a stale list cannot downgrade.
//   --source-manifest <file> supplies the Source Manifest (RFC-063) the package cites;
//   its hash is recomputed from its file list and must equal the citation.
// Exit status: 0 valid, 1 invalid, 2 usage or I/O error.

import { readFileSync } from "node:fs";
import { EvidenceJsonError, RESULT_LIMITS, decodeEvidenceBytes, parseEvidenceJson, verifyPackage, verifyReveal } from "../core/verify-core.js";

// RFC-071 — selective disclosure: `aletheia-verify reveal <reveal.json>
// --profile <name> [--package <package.json>] (--trusted-keys <file> |
// --fingerprint <hex> | --allow-embedded-keys) [--json]` verifies one
// revealed entry against its package's signed manifest and checkpoint.
// Exit status: 0 verified, 1 failed or unverifiable-by-policy, 2 usage.
if (process.argv[2] === "reveal") {
  const rargs = process.argv.slice(3);
  let revealPath = null;
  let profile = null;
  let revealPkgPath = null;
  let rTrustedKeysPath = null;
  const rFingerprints = [];
  let rAllowEmbedded = false;
  let rJson = false;
  const rusage = (message) => {
    if (message) process.stderr.write(`error: ${message}\n`);
    process.stderr.write("usage: aletheia-verify reveal <reveal.json> --profile <name> [--package <package.json>] (--trusted-keys <file> | --fingerprint <hex> | --allow-embedded-keys) [--json]\n");
    process.exit(2);
  };
  for (let i = 0; i < rargs.length; i += 1) {
    const a = rargs[i];
    if (a === "--profile") profile = rargs[++i] ?? rusage("--profile needs a value");
    else if (a === "--package") revealPkgPath = rargs[++i] ?? rusage("--package needs a file");
    else if (a === "--trusted-keys") rTrustedKeysPath = rargs[++i] ?? rusage("--trusted-keys needs a file");
    else if (a === "--fingerprint") rFingerprints.push(rargs[++i] ?? rusage("--fingerprint needs a value"));
    else if (a === "--allow-embedded-keys") rAllowEmbedded = true;
    else if (a === "--json") rJson = true;
    else if (!revealPath) revealPath = a;
    else rusage(`unexpected argument ${a}`);
  }
  if (!revealPath) rusage("no reveal file given");
  if (!profile) rusage("--profile is required (a profile states whether reveals are acceptable evidence)");
  let revealDoc;
  let rTrustedKeys;
  let revealPkg;
  try {
    revealDoc = parseEvidenceJson(decodeEvidenceBytes(readFileSync(revealPath)));
    if (rTrustedKeysPath) rTrustedKeys = parseEvidenceJson(decodeEvidenceBytes(readFileSync(rTrustedKeysPath)));
    if (revealPkgPath) revealPkg = parseEvidenceJson(decodeEvidenceBytes(readFileSync(revealPkgPath)));
  } catch (e) {
    rusage(e instanceof Error ? e.message : String(e));
  }
  const revealReport = await verifyReveal(revealDoc, {
    profile,
    ...(rTrustedKeys ? { trustedKeys: rTrustedKeys } : {}),
    ...(rFingerprints.length > 0 ? { fingerprints: rFingerprints } : {}),
    ...(rAllowEmbedded ? { allowEmbeddedKeys: true } : {}),
    ...(revealPkg ? { pkg: revealPkg } : {}),
  });
  if (rJson) {
    process.stdout.write(`${JSON.stringify(revealReport, null, 2)}\n`);
  } else {
    const line = (c) => `${c.severity === "error" ? "FAIL" : c.severity === "warning" ? "WARN" : " ok "}  ${c.id.padEnd(20)} ${c.message}`;
    process.stdout.write(`Aletheia ProofOS selective-disclosure reveal\n`);
    for (const c of revealReport.checks) process.stdout.write(`${line(c)}\n`);
    process.stdout.write(`\n${revealReport.revealVerdict === "verified" ? "VERIFIED" : revealReport.revealVerdict === "unverifiable-by-policy" ? "UNVERIFIABLE-BY-POLICY" : "FAILED"}: ${revealReport.errorCount} error(s), ${revealReport.warningCount} warning(s)\n`);
  }
  process.exit(revealReport.valid ? 0 : 1);
}

function usage(message) {
  if (message) process.stderr.write(`error: ${message}\n`);
  process.stderr.write(
    "usage: aletheia-verify <package.json> (--trusted-keys <file> | --fingerprint <hex> ... | --allow-embedded-keys) [--json] [--no-replay] [--fail-closed]\n",
  );
  process.exit(2);
}

const args = process.argv.slice(2);
let packagePath = null;
let trustedKeysPath = null;
const fingerprints = [];
let json = false;
let allowEmbeddedKeys = false;
let failClosed = false;
let replay = true;
let tsaRootFingerprint = null;
let revocationListPath = null;
let rootFingerprint = null;
let keysetPath = null;
let sourceManifestPath = null;
for (let i = 0; i < args.length; i += 1) {
  const a = args[i];
  if (a === "--trusted-keys") trustedKeysPath = args[++i] ?? usage("--trusted-keys needs a file");
  else if (a === "--revocation-list") revocationListPath = args[++i] ?? usage("--revocation-list needs a file");
  else if (a === "--fingerprint") fingerprints.push(args[++i] ?? usage("--fingerprint needs a value"));
  else if (a === "--root-fingerprint") rootFingerprint = args[++i] ?? usage("--root-fingerprint needs a hex value");
  else if (a === "--keyset") keysetPath = args[++i] ?? usage("--keyset needs a file");
  else if (a === "--source-manifest") sourceManifestPath = args[++i] ?? usage("--source-manifest needs a file");
  else if (a === "--tsa-root-fingerprint") tsaRootFingerprint = args[++i] ?? usage("--tsa-root-fingerprint needs a hex value");
  else if (a === "--json") json = true;
  else if (a === "--fail-closed") failClosed = true;
  else if (a === "--allow-embedded-keys") allowEmbeddedKeys = true;
  else if (a === "--no-replay") replay = false;
  else if (a === "--help" || a === "-h") usage();
  else if (!packagePath) packagePath = a;
  else usage(`unexpected argument ${a}`);
}
if (!packagePath) usage("no package file given");
if (trustedKeysPath && fingerprints.length > 0) usage("use either --trusted-keys or --fingerprint, not both");

let packageBytes;
let trustedKeys;
let revocationList;
let keysetStatement;
let sourceManifest;
try {
  packageBytes = readFileSync(packagePath);
  if (trustedKeysPath) trustedKeys = parseEvidenceJson(decodeEvidenceBytes(readFileSync(trustedKeysPath)));
  if (revocationListPath) revocationList = parseEvidenceJson(decodeEvidenceBytes(readFileSync(revocationListPath)));
  if (keysetPath) keysetStatement = parseEvidenceJson(decodeEvidenceBytes(readFileSync(keysetPath)));
  if (sourceManifestPath) sourceManifest = parseEvidenceJson(decodeEvidenceBytes(readFileSync(sourceManifestPath)));
} catch (e) {
  usage(e instanceof Error ? e.message : String(e));
}

// A package that is not strict JSON (duplicate member names, non-integer numbers, ...) is invalid:
// different JSON parsers could read different contents from it.
let pkg;
try {
  pkg = parseEvidenceJson(decodeEvidenceBytes(packageBytes));
} catch (e) {
  if (!(e instanceof EvidenceJsonError)) throw e;
  const report = { valid: false, failClosed, trust: "none", summary: {}, checks: [{ id: "format.json", ok: false, severity: "error", message: e.message }], errorCount: 1, warningCount: 0, verifiedClaims: [], unverifiedClaims: ["format.json"], warningClaims: [] };
  if (json) process.stdout.write(`${JSON.stringify({ ...report, limits: RESULT_LIMITS }, null, 2)}\n`);
  else process.stdout.write(`FAIL  format.json          ${e.message}\n\nINVALID: 1 error(s), 0 warning(s)\n`);
  process.exit(1);
}

const report = await verifyPackage(pkg, { trustedKeys, fingerprints, allowEmbeddedKeys, replay, failClosed, ...(revocationList ? { revocationList } : {}), ...(tsaRootFingerprint ? { tsaRootFingerprint } : {}), ...(rootFingerprint ? { rootFingerprint } : {}), ...(keysetStatement ? { keysetStatement } : {}), ...(sourceManifest ? { sourceManifest } : {}) });

if (json) {
  process.stdout.write(`${JSON.stringify({ ...report, limits: RESULT_LIMITS }, null, 2)}\n`);
} else {
  const s = report.summary;
  const line = (c) => `${c.severity === "error" ? "FAIL" : c.severity === "warning" ? "WARN" : " ok "}  ${c.id.padEnd(20)} ${c.message}`;
  process.stdout.write(`Aletheia ProofOS evidence package\n`);
  if (s.matterReference) process.stdout.write(`  matter     ${s.matterReference} (${s.matterId})\n  institution ${s.institution}\n  exported   ${s.generatedAt} (${s.exportMode})\n  trust      ${report.trust}\n`);
  if (failClosed) process.stdout.write(`  mode       fail-closed (warnings treated as failures)\n`);
  if (s.matterReference || failClosed) process.stdout.write(`\n`);
  for (const c of report.checks) process.stdout.write(`${line(c)}\n`);
  // Milestone 1: the five claim blocks, reported separately — never
  // collapsed into the single VALID/INVALID verdict below.
  process.stdout.write(`\nclaims (reported separately; substantive correctness is never established by verification):\n`);
  for (const name of ["integrity", "authorization", "executionCorrespondence", "policyReplay"]) {
    process.stdout.write(`  ${name.padEnd(24)} ${report.claims[name].status}\n`);
  }
  process.stdout.write(`  ${"substantiveCorrectness".padEnd(24)} ${report.claims.substantiveCorrectness.status} (review attestation present: ${report.claims.substantiveCorrectness.reviewAttestationPresent})\n`);
  process.stdout.write(`\n${report.valid ? "VALID" : "INVALID"}: ${report.errorCount} error(s), ${report.warningCount} warning(s)\n`);
  process.stdout.write(`\n${RESULT_LIMITS}\n`);
}
process.exit(report.valid ? 0 : 1);
