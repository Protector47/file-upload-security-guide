# Serving uploaded files safely

Most upload XSS bugs are serving bugs. The file was fine to store. It was not fine to render on the app origin. Controls: FU-21 to FU-25, FU-38 to FU-40, FU-45 to FU-47.

## Separate content domain

Serve user files from a different registrable domain, for example `example-usercontent.net` for an app on `example.com` (FU-21). A subdomain such as `files.example.com` is not enough: it shares cookies scoped to `.example.com` and it is same site for SameSite cookie rules.

## Headers on every user content response

~~~text
Content-Type: <detected type, or application/octet-stream>
Content-Disposition: attachment; filename="report.pdf"; filename*=UTF-8''report.pdf
X-Content-Type-Options: nosniff
Content-Security-Policy: default-src 'none'; sandbox
Cross-Origin-Resource-Policy: same-site
Referrer-Policy: no-referrer
Cache-Control: private, no-store
~~~

- Attachment by default. Inline only for raster images that the page shows in an img tag (FU-22).
- Content-Type from the detected type stored at intake, never echoed from the upload request (FU-23).
- CSP sandbox as a backstop if something still renders as a document (FU-24).
- `uploadguard.disposition.download_headers` builds this set.

With nginx, remember that `add_header` in a location block replaces all add_header lines from the server block. Repeat the security headers in each location or use an include. See [examples/nginx/upload-download.conf](../../examples/nginx/upload-download.conf).

## Caching

Authorized files must not be cached in a way that serves them to someone else (FU-25). Either send `Cache-Control: private, no-store` or make every grant a distinct signed URL and key the CDN cache on the full URL including the signature. Do not route user content through the app origin to "add auth". That puts it back on the origin you were trying to protect.

## SVG and HTML

- Reject SVG unless the feature needs it. If it does, rasterize to PNG in a sandboxed worker and serve the PNG (FU-38).
- If raw SVG has to be served, sanitize with an allowlist sanitizer, parse with DTDs and external entities disabled, and serve only from the content domain with the headers above (FU-39).
- HTML previews: content domain only, in an iframe with `sandbox` and without `allow-same-origin`, or convert to image or PDF first (FU-40).

## Download authorization

1. The browser asks the app for a file by id.
2. The app loads the record scoped by tenant and checks the user's access (FU-45). A bare `SELECT ... WHERE id = ?` is the bug.
3. The app checks the scan state is clean.
4. The app returns a presigned GET for the clean object, valid for a few minutes, with response header overrides for Content-Disposition and Content-Type where the storage service supports them (FU-46).

Share links are separate tokens that map to one object, expire, and can be revoked. Each use goes through the app, which issues a fresh short presigned URL. Never hand out a presigned URL as the share link (FU-47).

## Checks for a staging environment

~~~bash
curl -sI "$DOWNLOAD_URL" | grep -iE 'content-type|content-disposition|nosniff|content-security-policy|cache-control'
~~~

Run it against your own staging content domain for each file type the feature serves.
