# Quarantine and scanning pipeline

Scanning only helps if nothing can reach a file before the verdict and if every failure counts as not clean. Controls: FU-41 to FU-44 for scanning, FU-48 to FU-51 for logging, FU-52 to FU-55 for retention.

## State machine

~~~mermaid
stateDiagram-v2
    [*] --> pending: object created event
    pending --> clean: definite clean verdict + engine version
    pending --> infected: signature or heuristic match
    pending --> failed: error, timeout, too large, encrypted, unknown result
    failed --> pending: retry (bounded)
    clean --> [*]
    infected --> [*]
~~~

Rules:

- Only clean is downloadable (FU-41). The download handler checks the state, every time.
- A clean verdict records the engine and signature version (FU-42). When a signature update later flags a family, you know which files were scanned before it.
- Anything other than a definite clean or infected result is failed (FU-43). Retries are bounded. After the budget, a human looks at it.
- `uploadguard.scanstate` implements this. Use it as a reference for your own model, not a library dependency.

## Worker steps

1. Receive the storage event. Look up the pending record by key. No record means the object did not come through the app: log it and leave it for retention to delete (FU-20).
2. Check the stored size against the record and policy.
3. Sniff the type and compare with the allowlist and declared type (FU-06, FU-07).
4. Scan. Pass the file by path or stream to the engine. Set a timeout.
5. Record the verdict, engine version, SHA-256, and detected type.
6. On clean, copy to the clean bucket with the same key under a clean prefix. On infected, move to the evidence bucket and notify (FU-44).

## Scanner choices

- ClamAV (clamd) in a sidecar or separate service, signatures refreshed by freshclam at least daily.
- Cloud provider malware scanning for object storage, where available. Confirm what it does with files over its size limit and with encrypted archives, and map those outcomes to failed.
- A commercial engine behind the same interface.

Whatever you use, check its behavior for files over the size limit, password protected archives, and scan timeouts. Those must end in failed.

## Testing the infected path

Use the EICAR antivirus test file on staging only. It is a standard string that every engine flags and it is not malware. This repo does not ship it. Generate it in your staging test harness from the published EICAR specification, upload it, and follow it through verdict, move, notification, and blocked download.

## Logging

Log these events with user, tenant, key, SHA-256, size, detected type, and a reason code (FU-48):

| Event | Notes |
| --- | --- |
| upload.issued | expiry, size bound, declared type |
| upload.received | stored size |
| upload.rejected | reason code from the type check or archive check |
| scan.verdict | state, engine, signature version |
| file.downloaded | requesting user, grant id |
| file.shared, file.share_revoked | token id, never the token |
| file.deleted | derivatives deleted |

Never log full presigned URLs or file contents (FU-49).

## Alerts and health

- Infected verdicts, and bursts of rejects from one account (FU-50).
- Authorization failures on downloads of other tenants' files (FU-50).
- Age of the oldest pending object, signature age, and failed count (FU-51). A scanner that stops must page someone. Otherwise the pressure to "just let files through" wins.

## Retention

| Data | Default retention | Control |
| --- | --- | --- |
| Quarantine objects with no verdict | 24 hours | FU-52 |
| Rejected uploads | 3 days | FU-52 |
| Clean originals and derivatives | per feature, deleted together | FU-53 |
| Noncurrent versions | 7 to 30 days | FU-54 |
| Evidence samples | 30 days, security access only | FU-55 |

Track derivatives by parent id so deletion can find thumbnails, conversions, and extracted files (FU-53).
