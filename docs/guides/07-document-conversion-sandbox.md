# Document conversion sandboxing

Previews and thumbnails for Office files and PDFs mean running LibreOffice, Ghostscript, Poppler, or an OCR engine on untrusted input. Assume one of them will have a bug you have not patched yet. Design the worker so that bug gets a container with nothing in it. Controls: FU-34 to FU-37.

## Worker shape

- One job per pod, or one job per process with a fresh temp directory. No shared state between jobs.
- Non root, read only root filesystem, all capabilities dropped, no privilege escalation, seccomp RuntimeDefault (FU-34).
- No service account token mounted. No cloud credentials in the environment.
- Writable space is an emptyDir with a size limit.
- Optional: a stronger runtime such as gVisor or Kata for this workload only.

See [examples/kubernetes/converter-worker.yaml](../../examples/kubernetes/converter-worker.yaml).

## Network

Deny all egress except DNS and the storage proxy that hands the worker its input and takes its output (FU-35). Documents can reference remote templates, linked images, and external XML entities. A converter with egress is an SSRF client inside your network. Block `169.254.169.254` explicitly even if the default deny should cover it, because a later policy change can open it again.

## Limits

| Limit | Start with |
| --- | --- |
| Wall clock per job | 60 s |
| Memory | 1 GiB |
| CPU | 1 core |
| Pages rendered | 50 |
| Output size | 100 MB |

Kill on breach and mark the job failed (FU-36). Do not retry forever on the same input.

## Converter settings

- LibreOffice: run headless with a fresh profile per job, macro security at the highest level, and no update or extension checks (FU-37).
- Ghostscript: always run with `-dSAFER` (the default in current releases), and keep it patched. Prefer Poppler or a PDF library for simple rendering.
- PDF output you redistribute: strip JavaScript, launch actions, and embedded files, or flatten to images (FU-37).

## Check the output

~~~bash
qpdf --qdf --object-streams=disable out.pdf - | grep -cE '/JavaScript|/Launch|/EmbeddedFile'
~~~

Expect zero.

## Failure mode to design for

The converter is compromised. What can it reach? Write the answer in the design review. The right answer is "its own temp directory, the input file, the storage proxy for that one job, and nothing else".
