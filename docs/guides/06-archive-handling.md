# Archive handling

Archives are the upload type most likely to hurt you: path traversal on extract, resource exhaustion on decompress, and content that hides from scanners. Accept them only when the feature needs them. Controls: FU-30 to FU-33.

## Before extraction

Read the central directory and reject the archive if any entry:

- has an absolute path, a drive letter, or a `..` segment with either slash (FU-30)
- is a symlink, device, or FIFO (FU-30)
- is encrypted (FU-32)
- has a name that collides with another entry after case folding
- has a nested archive extension (FU-32)
- pushes the entry count, declared size, or compression ratio over the limits (FU-31)

## During extraction

Headers can lie. Count real bytes as you write and stop when an entry or the total crosses its limit (FU-31). Check the first bytes of each entry for archive magic, so a zip renamed to `.dat` is still caught (FU-32). Open target files with exclusive create so nothing is overwritten. Resolve each target path and confirm it stays inside the destination, which also catches a symlink planted in the destination ahead of time.

On any failure, delete everything this run wrote.

## Limits I start with

| Limit | Value |
| --- | --- |
| Entries | 1000 |
| Per entry size | 50 MB |
| Total size | 200 MB |
| Per entry ratio | 100 |
| Nesting | none |

`uploadguard.archive.safe_extract` implements this for zip with these defaults.

## After extraction

Every extracted file goes through the same type check and scan as a top level upload (FU-33). The archive passing does not mean its contents pass.

## Where to extract

In the sandboxed worker, in an emptyDir with a `sizeLimit` or a tmpfs with a size, with no network (FU-33). Never in a directory the web server serves or other jobs share.

## Language notes

- Python `zipfile.extractall` cleans names but does not enforce size limits. Use a checked loop.
- Python `tarfile`: pass `filter="data"` to `extractall` (3.12+, backported to security releases of earlier versions) and still enforce size limits.
- Java: check `ZipEntry.getName()` after `Path.normalize()` and `startsWith(dest)`. Count bytes from the stream, not `getSize()`.
- Go: `archive/zip` does not sanitize names for you. Use `filepath.IsLocal` (Go 1.20+) on each name.
- Node: avoid libraries that extract straight to disk without hooks. Validate each entry name and stream with a byte counter.
