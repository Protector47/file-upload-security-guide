# Presigned upload flow

Direct to storage uploads keep large bodies off your app servers. They also move enforcement into a signed policy, so the policy has to be tight. Controls: FU-17 to FU-20.

## Sequence

~~~mermaid
sequenceDiagram
    participant C as Client
    participant A as App API
    participant S as Storage
    participant W as Scanner worker
    C->>A: POST /uploads {name, size, type}
    A->>A: authz, policy check, generate key
    A->>A: insert pending record
    A-->>C: url + fields (expires in 300 s)
    C->>S: POST form with file
    S-->>W: object created event
    W->>A: look up pending record by key
    W->>W: size, sniff, scan
    W->>A: verdict
~~~

The client never calls "upload complete" to make a file usable. It can call it for UX, but the state changes only when the worker reports a verdict (FU-20).

## What to bind in the signature

| Field | Binding | Why |
| --- | --- | --- |
| Key | exact match | Stops writes anywhere else under the prefix (FU-19) |
| Size | content-length-range, min 1 | Stops oversized uploads at storage (FU-18) |
| Content-Type | exact match | Consistency check only, the worker still sniffs (FU-19) |
| Expiry | 300 s default, 900 s max | Limits the life of a leaked URL (FU-17) |

## AWS S3

Use presigned POST when you need a size range. Presigned PUT cannot carry content-length-range, so with PUT you sign Content-Length and check the stored size afterwards.

~~~python
import boto3
from uploadguard import UploadPolicy, generate_object_key, presigned_post_conditions

policy = UploadPolicy(allowed_types=frozenset({"png", "jpeg"}), max_bytes=10 * 1024 * 1024)
key = generate_object_key(tenant_id=session.tenant_id, extension=".png")
fields, conditions = presigned_post_conditions(policy, key, "image/png")

s3 = boto3.client("s3")
post = s3.generate_presigned_post(
    Bucket="example-uploads-quarantine",
    Key=key,
    Fields=fields,
    Conditions=conditions,
    ExpiresIn=policy.presign_expiry_seconds,
)
~~~

The resulting policy document looks like [examples/s3/presigned-post-policy.json](../../examples/s3/presigned-post-policy.json).

## Google Cloud Storage

- V4 signed POST policies support `content-length-range` and exact key and Content-Type conditions. Use them the same way as S3.
- For signed PUT URLs, sign the `x-goog-content-length-range` header (for example `1,10485760`) so GCS enforces the size. Check the object size in the finalize event handler anyway.
- Keep signed URL expiry at 15 minutes or less. V4 allows up to 7 days, which is far too long for uploads.

## Azure Blob Storage

- Issue a user delegation SAS (signed with Entra ID credentials) rather than an account key SAS, so you can revoke by revoking the delegation key.
- Scope the SAS to one blob, with create and write permissions only, and an expiry of a few minutes.
- SAS has no size condition. Enforce size by having the client declare it, checking the committed blob size in the BlobCreated event handler, and deleting oversized blobs.

## Mistakes I see in review

- `starts-with $key uploads/` in the policy. Any holder can write any key under uploads, including over other files.
- Expiry set to a day "so slow mobile uploads work". Use multipart upload with per part URLs instead.
- The app marks the upload ready when the client says so. The object might not exist, or might be a different file.
- Signed URLs logged in full by the API gateway. Strip query strings (FU-49).
