# PR review checklist

Use this when reviewing a change that adds or changes an upload, processing, or download path. Each item maps to a control. Paste the relevant section into the PR and tick what applies.

## Intake

- [ ] Body size limit at the proxy for this route (FU-01)
- [ ] Bytes counted while streaming, no full body buffering (FU-02)
- [ ] Rate limit and quota apply to this route (FU-03)
- [ ] Multipart part and field caps, body read timeout (FU-04)

## Type

- [ ] Allowlist declared next to the route (FU-05)
- [ ] Type detected from content on the server (FU-06)
- [ ] Extension, Content-Type, detected type must agree (FU-07)
- [ ] No HTML, SVG, XML, JS unless designed for, markup prefix rejected (FU-08)

## Names and storage

- [ ] Client filename not used in any path or key (FU-09)
- [ ] Display name cleaned at intake (FU-10)
- [ ] Temp paths contained, symlinks not followed (FU-11)
- [ ] Display name encoded in every sink, CSV formulas neutralized (FU-12)
- [ ] Not under a web root, no public bucket access (FU-13)
- [ ] Server generated random key with tenant segment (FU-14)
- [ ] Writes go to quarantine, reads come from clean (FU-15)
- [ ] Encrypted at rest, TLS only (FU-16)

## Presigned URLs

- [ ] Expiry 900 s or less (FU-17)
- [ ] Size bound in the signed policy (FU-18)
- [ ] Exact key and Content-Type conditions, no starts-with (FU-19)
- [ ] Usable only after the worker verifies the object (FU-20)

## Serving and download

- [ ] Served from the sandbox content domain (FU-21)
- [ ] Attachment by default, filename encoded per RFC 6266 and RFC 8187 (FU-22)
- [ ] nosniff and server chosen Content-Type (FU-23)
- [ ] CSP sandbox header (FU-24)
- [ ] Cache cannot serve one user's file to another (FU-25)
- [ ] Tenant scoped authorization on every download (FU-45)
- [ ] Short presigned GET issued after authorization (FU-46)
- [ ] Share links expire, revoke, and log (FU-47)

## Processing

- [ ] Images re encoded, metadata stripped, pixel limits before decode (FU-26, FU-27, FU-28)
- [ ] Image library policy and patch level (FU-29)
- [ ] Archive entries validated, limits enforced, nested and encrypted rejected (FU-30, FU-31, FU-32)
- [ ] Extraction in an isolated worker, outputs re checked (FU-33)
- [ ] Converters sandboxed, no egress, hard limits, macros off (FU-34, FU-35, FU-36, FU-37)
- [ ] SVG rejected or rasterized, raw SVG only from sandbox, no HTML on app origin (FU-38, FU-39, FU-40)

## Scanning, logging, retention

- [ ] Pending until clean, enforced in the download path (FU-41)
- [ ] Event driven scan, engine version recorded (FU-42)
- [ ] Every non clean result maps to failed (FU-43)
- [ ] Infected path blocks, moves, and notifies (FU-44)
- [ ] Lifecycle events logged with hash and reason codes (FU-48)
- [ ] No signed URLs or contents in logs (FU-49)
- [ ] Alerts for abuse signals (FU-50)
- [ ] Pending age and signature age monitored (FU-51)
- [ ] Lifecycle rules match documented retention (FU-52)
- [ ] Deletion covers derivatives and caches (FU-53)
- [ ] Noncurrent versions expire (FU-54)
- [ ] Evidence samples restricted (FU-55)

## Tests the PR should include

- A file with the right extension and the wrong content.
- A name with `../`, CRLF, and U+202E.
- A file one byte over the size limit.
- For archives: traversal entry, symlink entry, high ratio entry.
- A download attempt from another tenant.
