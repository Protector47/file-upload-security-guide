# Security policy

This repo is documentation, example configs, and a small stdlib Python reference package. It holds no secrets and runs no services.

## Reporting a problem

If something here would weaken an upload pipeline if followed (a wrong header, an example policy that grants more than it says, a check in uploadguard that passes a dangerous file), open an issue. If it should not be public until fixed, use GitHub private vulnerability reporting on this repository (Security tab, "Report a vulnerability").

Include the file, the control id or function name, what is wrong, and what you think it should say.

## Test data

All test fixtures are generated in code. There is no malware in this repo. If you find something that looks like a real malicious sample or a real credential, report it privately as above.

## Scope

Bugs in ImageMagick, LibreOffice, cloud storage services, or scanners go to those projects and vendors. Reports about systems you do not own are out of scope.
