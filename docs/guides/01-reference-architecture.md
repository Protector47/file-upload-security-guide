# Reference architecture

This is the layout I recommend for any feature that accepts files from users. It assumes object storage (S3, GCS, or Azure Blob) and a queue. The same split works on a single server with directories and a cron job, it is just harder to keep the permissions honest.

Controls: FU-01 to FU-16. Later stages are covered in the other guides.

## Flow

~~~mermaid
flowchart LR
    C[Client] -->|1. request upload| API[App API]
    API -->|2. pending record| DB[(Upload table)]
    API -->|3. presigned POST, 5 min| C
    C -->|4. PUT or POST bytes| Q[(Quarantine bucket)]
    Q -->|5. object created event| SQ[[Scan queue]]
    SQ --> SC[Scanner and type check worker]
    SC -->|6. verdict| DB
    SC -->|7. copy if clean| CL[(Clean bucket)]
    CL --> PW[Processing workers<br/>images, archives, documents]
    PW --> CL
    U[User browser] -->|8. download request| API
    API -->|9. authz, short presigned GET| U
    U -->|10. fetch| CDN[usercontent sandbox domain]
    CDN --> CL
~~~

## The rules behind the picture

1. The app never handles file bytes on the request path if it can avoid it. It issues a narrow presigned URL and records a pending upload (FU-17 to FU-20).
2. Bytes land in a quarantine bucket. Nothing reads from quarantine except the scanner (FU-15).
3. The scanner worker does type detection and malware scanning. Only a clean verdict copies the object to the clean bucket (FU-41 to FU-44).
4. Processing workers read clean objects and write derivatives back to clean storage. They run sandboxed, with no network (FU-34 to FU-37).
5. Downloads go through the app for authorization, then to a separate content domain with a short presigned URL (FU-21 to FU-25, FU-45 to FU-47).

## Intake limits

Set limits in layers. Each layer catches what the one before it missed.

| Layer | Limit | Control |
| --- | --- | --- |
| Load balancer or proxy | Body size per route, read timeout | FU-01, FU-04 |
| App handler | Per file bytes counted while streaming, multipart part caps | FU-02, FU-04 |
| Storage policy | content-length-range in the presigned POST | FU-02, FU-18 |
| Account | Upload rate per user and tenant, storage quota | FU-03 |

If the app does receive bytes directly, stream to a temp file with a running count. Do not call `request.body`, `await req.arrayBuffer()`, or the equivalent on an upload route.

## Type validation

- Each feature has its own allowlist. Avatars need png, jpeg, webp. Invoices need pdf. Nobody needs "any" (FU-05).
- Detect type from magic bytes on the server. `uploadguard.sniff` shows the approach for a small set of formats (FU-06).
- The extension, the declared Content-Type, and the detected type must agree. Disagreement is a reject with a logged reason (FU-07).
- Reject HTML, SVG, XML, and JavaScript unless the feature was designed for them. Also reject files whose first bytes look like markup, whatever they claim to be (FU-08).

## Filenames and keys

The client filename is display metadata. That is all it is (FU-09).

- Clean it once at intake with something like `safe_display_name` and store the result (FU-10).
- Generate the object key on the server: `quarantine/<tenant>/<yyyy>/<mm>/<32 hex>.<ext>`. The extension comes from the detected type, not the client (FU-14).
- Workers that need local files use a per job temp directory and check that every resolved path stays inside it (FU-11).
- Wherever the display name is shown again (admin pages, emails, CSV exports), encode for that context (FU-12).

## Storage

- No public access at the account or bucket level. Uploads never sit under a web root (FU-13).
- Two buckets, quarantine and clean, with roles that each touch only what they need (FU-15).
- Default encryption with a managed key, and a bucket policy that denies non TLS requests (FU-16). See [examples/s3/quarantine-bucket-policy.json](../../examples/s3/quarantine-bucket-policy.json).

## Role matrix

| Role | Quarantine | Clean | Evidence |
| --- | --- | --- | --- |
| App API | issue presigned PUT or POST only | issue presigned GET only | none |
| Scanner | read, delete | write | write |
| Processing workers | none | read, write derivatives | none |
| Security responders | read | read | read |

If a role in your design needs more than this, write down why in the design review.
