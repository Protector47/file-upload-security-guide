# Examples

Starting points, not drop in configs. Replace example names, ARNs, and limits with your own and test on staging.

| File | What it shows | Controls |
| --- | --- | --- |
| [nginx/upload-download.conf](nginx/upload-download.conf) | Upload route limits and a sandbox content host with security headers | FU-01, FU-04, FU-21 to FU-25 |
| [s3/quarantine-bucket-policy.json](s3/quarantine-bucket-policy.json) | Quarantine bucket: TLS only, role separation, KMS encryption | FU-13, FU-15, FU-16 |
| [s3/presigned-post-policy.json](s3/presigned-post-policy.json) | Decoded presigned POST policy with exact key, type, and size bounds | FU-17 to FU-19 |
| [imagemagick/policy.xml](imagemagick/policy.xml) | Deny by default coder, delegate, and path policy with resource limits | FU-28, FU-29 |
| [kubernetes/converter-worker.yaml](kubernetes/converter-worker.yaml) | Locked down document converter Job and egress NetworkPolicy | FU-33 to FU-36 |

The test suite parses every file here (JSON, XML, YAML) and checks the key settings, so edits that break them fail CI.
