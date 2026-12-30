# Image pipeline

Avatars, receipts, product photos. Most apps accept images, and most image bugs come from feeding untrusted bytes to a large decoding library on a box that can do too much. Controls: FU-26 to FU-29.

## Steps

1. Intake checks: size, allowlist (png, jpeg, webp, maybe gif), magic bytes (FU-02, FU-05, FU-06).
2. Read the header only and check width, height, total pixels, and frame count against limits before decoding (FU-28).
3. Decode in a sandboxed worker with memory and time limits.
4. Apply EXIF orientation, then strip EXIF, XMP, IPTC, and comments (FU-27).
5. Re encode to a fixed format and quality. Resize to the sizes the product uses (FU-26).
6. Write derivatives to the clean bucket. Serve only derivatives.

## Limits I start with

| Limit | Avatar | Document photo |
| --- | --- | --- |
| File size | 5 MB | 20 MB |
| Width or height | 4096 px | 10000 px |
| Total pixels | 16 MP | 50 MP |
| Frames | 1 | 1 |
| Decode time | 5 s | 20 s |

Change them for your product, but set them on purpose.

## Pillow

~~~python
from PIL import Image, ImageOps

Image.MAX_IMAGE_PIXELS = 50_000_000  # Pillow raises DecompressionBombError above 2x this

with Image.open(path) as im:  # lazy: reads the header only
    if im.width > 10_000 or im.height > 10_000:
        raise ValueError("dimensions")
    if getattr(im, "n_frames", 1) > 1:
        raise ValueError("animated")
    im = ImageOps.exif_transpose(im)
    im = im.convert("RGB")
    im.thumbnail((2048, 2048))
    im.save(out_path, "JPEG", quality=85)  # no exif= argument, so metadata is dropped
~~~

Make the warning an error too: `warnings.simplefilter("error", Image.DecompressionBombWarning)`.

## ImageMagick

Ship a restrictive `policy.xml` in the worker image (FU-29). Start from [examples/imagemagick/policy.xml](../../examples/imagemagick/policy.xml):

- Deny all coders and modules, then allow the few you need.
- Deny all delegates. Ghostscript, curl, and other external programs are how most historical ImageMagick bugs became RCE.
- Deny indirect reads with the `@` path pattern.
- Set memory, disk, width, height, area, time, and thread limits.

Check it took effect with `magick -list policy` in the built image. Pass explicit format prefixes on input (`png:input`) so the library does not guess.

## libvips

libvips is faster and has a smaller attack surface for common formats. Set `VIPS_BLOCK_UNTRUSTED=1` (or call the equivalent API) to block loaders that are not fuzzed for untrusted input, and still enforce pixel limits before decode.

## Test cases

- PNG with a text marker appended after IEND. The served version must not contain it (FU-26).
- Photo with GPS tags. The served version must have none (FU-27).
- PNG generated in the test with huge declared dimensions and tiny content. Rejected before full decode (FU-28).
- File that is valid as two formats at once. Rejected by the sniffer or neutralized by re encoding.
