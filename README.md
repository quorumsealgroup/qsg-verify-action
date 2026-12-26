# QSG Verify — Offline SHA-256 Checksum Verifier

A zero-dependency GitHub Action that checks downloaded or built artifacts against SHA-256 checksums, entirely offline.

Use it to confirm that a release archive, firmware image, script bundle, or model file matches the checksum you expect, or that every file listed in a standard `SHA256SUMS.txt` / `CHECKSUMS.txt` manifest is present and unchanged. The action uses only Node.js built-ins (`node:crypto`, `node:fs`, `node:path`). It makes no network calls, sends no telemetry, and installs no packages.

## Scope

**Offline SHA-256 file and checksum-list verification.**

This action compares SHA-256 digests. It does not verify digital signatures. A matching checksum shows that a file is identical to the one the checksum was computed from; it does not, by itself, prove who published that checksum. Obtain expected checksums from a source you trust.

## Usage

### Verify a single file

```yaml
- name: Verify release archive
  uses: quorumsealgroup/qsg-verify-action@v1
  with:
    file: dist/app-v1.2.0.zip
    expected-sha256: 3b1f...64-hex-characters...9c2e
```

### Verify a SHA256SUMS.txt manifest

```yaml
- name: Verify release checksums
  uses: quorumsealgroup/qsg-verify-action@v1
  with:
    manifest: dist/SHA256SUMS.txt
    base-dir: dist
```

Paths listed inside the manifest are resolved from `base-dir` (default: the workspace root, `.`). The `manifest` path itself is resolved from the workspace root unless it is absolute.

### Read the results in a later step

```yaml
- name: Verify release checksums
  id: verify
  uses: quorumsealgroup/qsg-verify-action@v1
  with:
    manifest: SHA256SUMS.txt
    fail-on-mismatch: false

- name: Show verdict
  run: echo "Verdict ${{ steps.verify.outputs.verdict }}"
```

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `manifest` | No | — | Path to a `SHA256SUMS.txt` / `CHECKSUMS.txt` manifest. |
| `file` | No | — | Path to a single file to verify against `expected-sha256`. |
| `expected-sha256` | No | — | Expected 64-character hex SHA-256 digest for `file`. |
| `base-dir` | No | `.` | Base directory for resolving relative paths in the manifest and a relative `file` path. |
| `fail-on-mismatch` | No | `true` | Fail the step on any mismatch, missing file, unsafe path, or malformed manifest line. Set to `false` to report the verdict without failing the step. |

Provide `manifest`, or `file` together with `expected-sha256`, or both. If nothing is provided, the action fails closed.

### Supported manifest lines

- GNU text form: `<sha256>  <relative-path>`
- GNU binary form: `<sha256> *<relative-path>`
- Blank lines and lines starting with `#` are ignored.

## Outputs

| Output | Description |
| --- | --- |
| `verdict` | `VERIFIED` when every checked file matched; `TAMPER` otherwise. |
| `verified-count` | Number of files whose SHA-256 digest matched. |
| `failed-count` | Number of files that mismatched, were missing, or were rejected, plus input errors. |
| `json-report` | Machine-readable JSON report with per-file status, expected digest, and actual digest. |

Each run also writes a Markdown summary to the workflow's job summary.

## Fail-closed behavior

The verdict is `TAMPER` (and, by default, the step fails) when any of the following happens:

- A file's SHA-256 digest does not match.
- A listed file is missing or is not a regular file.
- A manifest path uses `..`, is absolute, or passes through a symlink that resolves outside `base-dir`.
- A manifest line is malformed, the manifest is empty, or the same path is listed twice.
- Inputs are missing, contradictory, or invalid.

Digests are compared with `crypto.timingSafeEqual`.

## Requirements

- GitHub-hosted or self-hosted runners with the Node.js 20 action runtime (Linux, Windows, or macOS).

## Development

```bash
node --test tests/verify-action.test.mjs
```

## Need more than checksums?

Need offline hybrid post-quantum signatures (`Ed25519` + NIST FIPS 204 `ML-DSA-65`), dual `SHA-256`/`SHA-512` digests, and fail-closed pinned-key verification for releases, firmware, scripts, and AI model weights? See [QSG SealSign](https://quorumsealgroup.com/sealsign/) — and pair with [QSG Watchdog](https://quorumsealgroup.com/watchdog/) for offline host containment.

## Official links

- Quorum Seal Group: [https://quorumsealgroup.com/](https://quorumsealgroup.com/)
- qsg-verify command-line verifier: [https://github.com/quorumsealgroup/qsg-verify](https://github.com/quorumsealgroup/qsg-verify)
- Email: [hello@quorumsealgroup.com](mailto:hello@quorumsealgroup.com)
- Phone: +1 (302) 927-8495

## License

MIT License. Copyright (c) 2026 Quorum Seal Group. See [LICENSE](LICENSE).
