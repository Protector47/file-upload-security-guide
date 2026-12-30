# Upload feature threat model

Copy this file next to the feature's design doc. Keep it to what applies.

Feature:
Data classification of uploaded files:
Diagram link:

## Assets

- Uploaded files and their derivatives
- Other users' and tenants' files in the same storage
- Application origin and session cookies
- Worker hosts and the network they sit on
- Storage credentials and signing keys

## Trust boundaries

1. Browser or client to app API
2. Client to object storage (presigned URL)
3. Storage event to scanner and processing workers
4. Workers to internal network and cloud metadata
5. Content domain to browser

## Threats

| ID | Boundary | Threat | Controls | Status | Notes |
| --- | --- | --- | --- | --- | --- |
| T1 | 1 | Oversized or endless body exhausts the app | FU-01, FU-02, FU-04 | | |
| T2 | 1, 2 | Upload flood runs up cost or fills the scan queue | FU-03 | | |
| T3 | 1 | Wrong type stored and later executed or rendered | FU-05 to FU-08 | | |
| T4 | 1 | Filename writes outside intended path or overwrites a file | FU-09 to FU-11 | | |
| T5 | 1, 5 | Filename injects into headers, logs, or exports | FU-10, FU-12, FU-22 | | |
| T6 | 2 | Leaked presigned URL reused or used for other keys | FU-17 to FU-19 | | |
| T7 | 2, 3 | Object used before verification or scan | FU-20, FU-41 | | |
| T8 | 3 | Scan bypassed through error, timeout, or encryption | FU-43 | | |
| T9 | 3 | Decoder bug exploited by crafted image | FU-26, FU-28, FU-29 | | |
| T10 | 3 | Zip slip or zip bomb in archive handling | FU-30 to FU-33 | | |
| T11 | 3, 4 | Converter compromise reaches network or credentials | FU-34, FU-35 | | |
| T12 | 3 | Converter hangs or exhausts resources | FU-36 | | |
| T13 | 5 | Uploaded file renders as HTML or SVG with app privileges | FU-21, FU-23, FU-24, FU-38 to FU-40 | | |
| T14 | 1, 5 | User downloads another tenant's file | FU-45 to FU-47, FU-25 | | |
| T15 | all | Abuse goes unnoticed | FU-48, FU-50, FU-51 | | |
| T16 | all | Files kept longer than allowed, or deleted incompletely | FU-52 to FU-55 | | |
| T17 | 3 | Metadata in images leaks location or device | FU-27 | | |

Status values: mitigated, partial, accepted, not applicable. Accepted risks need an owner and a review date.

## Abuse cases to test on staging

- [ ] Correct extension, wrong content
- [ ] Content-Type and extension disagree
- [ ] Markup prefixed file claiming to be an image
- [ ] File one byte over the limit, chunked with no Content-Length
- [ ] Archive with traversal entry, symlink entry, high ratio entry, nested archive
- [ ] Image with huge declared dimensions
- [ ] Download of another tenant's file id
- [ ] Reuse of an expired presigned URL
- [ ] EICAR antivirus test file through the infected path

## Residual risk

Write what is left after the controls above, in two or three sentences.
