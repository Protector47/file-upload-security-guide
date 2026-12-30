<p align="center">
  <img src="assets/banner.svg" alt="File Upload Security Guide" width="100%">
</p>

# File Upload Security Guide

[![CI](https://github.com/Protector47/file-upload-security-guide/actions/workflows/ci.yml/badge.svg)](https://github.com/Protector47/file-upload-security-guide/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Design notes for teams building file upload and document processing into their own applications. It covers intake limits, type detection, filenames and object keys, presigned URLs, quarantine and scanning, safe serving, image and archive handling, and sandboxed document conversion.

Upload bugs in review are rarely clever. A download endpoint that takes a file id and skips the tenant check. A presigned URL valid for a week with `starts-with` on the key. SVG avatars served from the main domain. ImageMagick with the default policy and Ghostscript installed. A scanner that marks files clean when it times out. This repo lists the controls that prevent those, explains the architecture they fit into, and ships a small stdlib Python package that shows the checks in code.

## Contents

- [Quick start](#quick-start)
- [Using it in a design review](#using-it-in-a-design-review)
- [Control summary](#control-summary)
- [Guides](#guides)
- [Templates](#templates)
- [Examples](#examples)
- [uploadguard reference package](#uploadguard-reference-package)
- [Repository layout](#repository-layout)
- [Checks](#checks)
- [Scope](#scope)
- [License](#license)

## Quick start

~~~bash
git clone https://github.com/Protector47/file-upload-security-guide.git
cd file-upload-security-guide
python -m pip install -r requirements-dev.txt

python scripts/validate_controls.py
python -m pytest -q
~~~

Read [docs/guides/01-reference-architecture.md](docs/guides/01-reference-architecture.md) first. The other guides assume that layout.

## Using it in a design review

1. Before building, have the feature owner fill in [templates/design-review-questionnaire.md](templates/design-review-questionnaire.md).
2. Walk the [threat model template](templates/upload-threat-model.md) together and mark each threat mitigated, partial, accepted, or not applicable.
3. For each gap, pull the matching control from [docs/controls/](docs/controls/). Each control has the risk, the requirement, and verify steps you can run against your own staging environment.
4. At PR time, paste the relevant sections of [docs/guides/08-pr-review-checklist.md](docs/guides/08-pr-review-checklist.md) into the review.
5. Before launch, run the abuse cases at the end of the threat model on staging.

## Control summary

55 controls in [docs/controls/](docs/controls/), one YAML file per domain. Each control has `id`, `title`, `severity`, `risk`, `requirement`, `verify`, and `references`.

| Domain | Controls | Critical | High | Medium | Low | Guide |
| --- | --- | --- | --- | --- | --- | --- |
| Intake and size limits | FU-01 to FU-04 | 0 | 2 | 2 | 0 | [01-reference-architecture.md](docs/guides/01-reference-architecture.md) |
| Type validation | FU-05 to FU-08 | 1 | 2 | 1 | 0 | [01-reference-architecture.md](docs/guides/01-reference-architecture.md) |
| Filename and path handling | FU-09 to FU-12 | 1 | 1 | 2 | 0 | [01-reference-architecture.md](docs/guides/01-reference-architecture.md) |
| Storage isolation and object keys | FU-13 to FU-16 | 1 | 2 | 1 | 0 | [01-reference-architecture.md](docs/guides/01-reference-architecture.md) |
| Presigned URL design | FU-17 to FU-20 | 0 | 4 | 0 | 0 | [02-presigned-uploads.md](docs/guides/02-presigned-uploads.md) |
| Serving uploaded content | FU-21 to FU-25 | 1 | 3 | 1 | 0 | [04-safe-serving.md](docs/guides/04-safe-serving.md) |
| Image processing | FU-26 to FU-29 | 0 | 3 | 1 | 0 | [05-image-pipeline.md](docs/guides/05-image-pipeline.md) |
| Archive handling | FU-30 to FU-33 | 1 | 2 | 1 | 0 | [06-archive-handling.md](docs/guides/06-archive-handling.md) |
| Office and PDF processing | FU-34 to FU-37 | 0 | 3 | 1 | 0 | [07-document-conversion-sandbox.md](docs/guides/07-document-conversion-sandbox.md) |
| SVG and HTML handling | FU-38 to FU-40 | 1 | 2 | 0 | 0 | [04-safe-serving.md](docs/guides/04-safe-serving.md) |
| Malware scanning | FU-41 to FU-44 | 1 | 2 | 1 | 0 | [03-quarantine-and-scanning.md](docs/guides/03-quarantine-and-scanning.md) |
| Authorization on download | FU-45 to FU-47 | 1 | 1 | 1 | 0 | [04-safe-serving.md](docs/guides/04-safe-serving.md) |
| Logging and detection | FU-48 to FU-51 | 0 | 1 | 3 | 0 | [03-quarantine-and-scanning.md](docs/guides/03-quarantine-and-scanning.md) |
| Retention and deletion | FU-52 to FU-55 | 0 | 0 | 2 | 2 | [03-quarantine-and-scanning.md](docs/guides/03-quarantine-and-scanning.md) |
| **Total** | **55** | **8** | **28** | **17** | **2** | |

References are the OWASP File Upload Cheat Sheet, OWASP ASVS 5.0 chapter V5 (File Handling), CWE ids, RFCs, and vendor documentation by name. Section numbers are left out where they could not be checked.

## Guides

| Guide | Covers |
| --- | --- |
| [docs/guides/01-reference-architecture.md](docs/guides/01-reference-architecture.md) | End to end layout with a diagram, intake limits, type checks, keys, storage roles |
| [docs/guides/02-presigned-uploads.md](docs/guides/02-presigned-uploads.md) | Presigned POST and PUT on S3, GCS signed URLs, Azure user delegation SAS |
| [docs/guides/03-quarantine-and-scanning.md](docs/guides/03-quarantine-and-scanning.md) | Scan state machine, fail closed rules, logging, alerts, retention |
| [docs/guides/04-safe-serving.md](docs/guides/04-safe-serving.md) | Content domain, response headers, caching, SVG and HTML, download authorization |
| [docs/guides/05-image-pipeline.md](docs/guides/05-image-pipeline.md) | Re encoding, metadata, pixel limits, ImageMagick and libvips settings |
| [docs/guides/06-archive-handling.md](docs/guides/06-archive-handling.md) | Zip slip, zip bombs, nesting, per language notes |
| [docs/guides/07-document-conversion-sandbox.md](docs/guides/07-document-conversion-sandbox.md) | Sandboxed converter workers for Office and PDF |
| [docs/guides/08-pr-review-checklist.md](docs/guides/08-pr-review-checklist.md) | Checklist for upload related pull requests |

## Templates

- [templates/design-review-questionnaire.md](templates/design-review-questionnaire.md): questions to answer before building an upload feature.
- [templates/upload-threat-model.md](templates/upload-threat-model.md): threats mapped to controls, with abuse cases to test on staging.

## Examples

See [examples/README.md](examples/README.md).

- [examples/nginx/upload-download.conf](examples/nginx/upload-download.conf): upload route limits and a sandbox content host.
- [examples/s3/quarantine-bucket-policy.json](examples/s3/quarantine-bucket-policy.json) and [examples/s3/presigned-post-policy.json](examples/s3/presigned-post-policy.json): bucket policy and a decoded POST policy.
- [examples/imagemagick/policy.xml](examples/imagemagick/policy.xml): deny by default ImageMagick policy.
- [examples/kubernetes/converter-worker.yaml](examples/kubernetes/converter-worker.yaml): locked down converter Job and NetworkPolicy.

## uploadguard reference package

Stdlib only, Python 3.10 or newer. It is reference code to read and port, not a framework. Copy what fits.

| Module | What it does | Controls |
| --- | --- | --- |
| `uploadguard/sniff.py` | Magic byte detection for png, jpeg, gif, webp, pdf, zip, docx, xlsx, pptx, mp4; markup prefix check; extension and Content-Type agreement | FU-05 to FU-08 |
| `uploadguard/names.py` | Display name cleaning, server generated object keys, relative path check | FU-09 to FU-14 |
| `uploadguard/archive.py` | Zip extraction with path, symlink, entry count, size, ratio, nesting, and encryption checks | FU-30 to FU-33 |
| `uploadguard/policy.py` | Upload policy validation, per file decision, S3 presigned POST conditions | FU-01 to FU-08, FU-17 to FU-20 |
| `uploadguard/disposition.py` | Content-Disposition builder and download response headers | FU-21 to FU-25 |
| `uploadguard/scanstate.py` | pending, clean, infected, failed state machine that fails closed | FU-41 to FU-44 |

~~~python
from uploadguard import UploadPolicy, check_upload, generate_object_key, download_headers

policy = UploadPolicy(allowed_types=frozenset({"png", "jpeg"}), max_bytes=5 * 1024 * 1024)

decision = check_upload(policy, data, filename="avatar.png", declared_type="image/png")
if not decision.allowed:
    log.info("upload rejected", extra={"reasons": decision.reasons})
    raise BadRequest()

key = generate_object_key(tenant_id=session.tenant_id, extension=".png")
headers = download_headers("avatar.png", "image/png", inline=True)
~~~

The tests build every fixture in code: small valid headers for each format, zips with traversal entries, symlink entries, high ratio entries, and nested archives. No real malware is included. The EICAR test file is mentioned in the scanning guide as a staging test and is not in this repo.

## Repository layout

~~~text
assets/          banner and logo
docs/controls/   control catalog, one YAML file per domain (FU-01 to FU-55)
docs/guides/     architecture and topic guides
examples/        nginx, S3 policies, ImageMagick policy, Kubernetes converter worker
scripts/         catalog validation and dash check
templates/       design review questionnaire and threat model
tests/           pytest suite
uploadguard/     stdlib reference package
~~~

## Checks

~~~bash
python -m pip install -r requirements-dev.txt
ruff check .
python scripts/validate_controls.py
python scripts/check_dashes.py
python -m pytest -q
~~~

CI runs these on Python 3.10 to 3.13, plus markdownlint and a relative link check. Actions are pinned by commit SHA and the workflow token is read only.

## Scope

This repo is for engineers securing upload features in applications they own or are responsible for. It has no exploit payloads, no attack tooling, and nothing that targets third party systems. Run the verify steps only against your own staging or test environments.

## License

MIT. See [LICENSE](LICENSE).

---

Maintained by [Protector47](https://github.com/Protector47)

<https://www.protector47.com/>
