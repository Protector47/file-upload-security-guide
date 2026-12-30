# Contributing

Useful contributions:

- Corrections where a control, limit, header, or vendor setting is wrong or out of date.
- Verify steps that worked on a real staging environment.
- Ports of the uploadguard checks to other languages, with tests.
- Examples for other storage services, proxies, or runtimes.

## Adding or changing a control

1. Add it to the matching file in `docs/controls/`. IDs run FU-01 upward in file order with no gaps. If you insert one, renumber the rest and update ids in the guides, templates, README, and module docstrings.
2. Fill every field: `id`, `title`, `severity` (critical, high, medium, low), `risk`, `requirement`, `verify` (at least one step a team can run against its own staging environment), and `references`.
3. References: CWE ids, OWASP cheat sheet names, ASVS chapter names, RFCs, and vendor documentation by name. Do not add section numbers you have not checked.
4. Mention the control id in the guide named in the file. The validator checks this.
5. Update the control summary table in the README if counts change.

## Changing uploadguard

- Keep it stdlib only.
- Every new check gets a test that makes it fire and one that shows it stays quiet on good input.
- Build fixtures in code. Do not commit real malware, real exploit files, or user data. If a test needs an antivirus test marker, generate EICAR at test time on your own machine and do not commit it.

## Style

- Short, direct sentences. Write for the engineer who has to build or review the feature.
- No em dashes or en dashes. `scripts/check_dashes.py` enforces this.
- Use example domains (example.com, example-usercontent.net) and placeholder account ids.

## Out of scope

Exploit payload collections, scanners or tooling aimed at systems you do not own, and bypass write ups for specific products.

## Checks

~~~bash
python -m pip install -r requirements-dev.txt
ruff check .
python scripts/validate_controls.py
python scripts/check_dashes.py
python -m pytest -q
~~~
