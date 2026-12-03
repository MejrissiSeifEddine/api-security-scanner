# apiscan

A small command-line tool that reads an API's OpenAPI file and checks the running
API for a set of common problems from the
[OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/).

It is a personal learning project. I wrote it to turn the manual checks I do
when testing an API (replay a request without the token, replay it as another
user, look at what the response really contains) into something repeatable.
It is deliberately small: about 700 lines of Python, seven checks, no plugins.
It is not a replacement for OWASP ZAP, Burp Suite or a manual test.

**Only scan APIs you own or have written permission to test.** The tool refuses
to run unless the configuration file contains `authorized: true`.

## What it checks

| Check | OWASP category | How it decides |
|---|---|---|
| `bola` | API1 Broken Object Level Authorization | Reads an object owned by user A with A's token, then with user B's token. If B gets a 2xx answer, ownership is not enforced. |
| `auth` | API2 Broken Authentication | Replays every protected GET with no token, a junk token, a JWT with an altered signature and a JWT with `alg: none`. Any 2xx answer is a finding. |
| `exposure` | API3 Broken Object Property Level Authorization | Looks for sensitive field names (`password_hash`, `api_key`, ...) and for fields that are returned but not in the OpenAPI response schema. Reports names only, never values. |
| `mass_assignment` | API3 Broken Object Property Level Authorization | Sends an update with an extra field such as `role`, then reads the object back. Runs only with `allow_writes: true`. |
| `rate_limit` | API4 Unrestricted Resource Consumption | Sends 20 requests (hard ceiling: 50) to one endpoint named in the config and looks for a 429 or rate-limit headers. |
| `misconfig` | API8 Security Misconfiguration | CORS reflecting an arbitrary origin, missing security headers, version banners, stack traces in error answers. |
| `inventory` | API9 Improper Inventory Management | Requests a fixed list of 12 well-known debug/documentation paths and reports those that answer but are not in the spec. |

By default the scan only sends GET requests, plus the login calls and the
rate-limit requests you configure. The one check that changes data
(`mass_assignment`) needs two explicit settings.

## Try it in two minutes

The repository ships a small notes API (`demo/app.py`) in two versions: one
with planted flaws, one with the same flaws fixed. Each flaw is marked with a
`VULN` comment next to the corrected code.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

# terminal 1: the vulnerable API, on 127.0.0.1:5001
python -m demo.app

# terminal 2: scan it
python -m apiscan --config demo/scan.yaml --html report.html --json report.json
```

Shortened output:

```text
[CRITICAL] JWT signature is not verified
           GET /notes/{noteId}  (API2:2023 Broken Authentication)
           GET /notes/1 with JWT with altered signature returned 200 (valid token returned 200).
[HIGH    ] A user can read an object that belongs to another user
           GET /notes/{noteId}  (API1:2023 Broken Object Level Authorization)
           GET /notes/1: owner 'alice' got 200, other user 'bob' got 200 with an identical body.
[HIGH    ] Client can set fields it should not control (mass assignment)
           PATCH /users/me  (API3:2023 Broken Object Property Level Authorization)
[MEDIUM  ] No rate limiting observed
           POST /login  (API4:2023 Unrestricted Resource Consumption)
...
Summary: 8 critical, 5 high, 4 medium, 2 low, 1 info
```

Stop the API, start the corrected version with `python -m demo.app --fixed`,
and run the same command again: only the informational banner note remains.

## Scanning your own API

Copy `demo/scan.yaml` and adapt it. The important parts:

```yaml
base_url: http://127.0.0.1:8000
spec: openapi.yaml
authorized: true          # you confirm you may test this target
delay: 0.1                # seconds between requests

users:                    # two ordinary accounts; the first is "user A"
  alice:
    token_env: APISCAN_TOKEN_A      # or `token:` or a `login:` block
    params: {noteId: 1}             # path-parameter values owned by this user
  bob:
    token_env: APISCAN_TOKEN_B
    params: {noteId: 2}
```

The `params` section is what makes the BOLA check reliable: instead of guessing
ids, you tell the tool which object belongs to which test user.

The exit code is 0 when nothing reaches the `--fail-on` severity (default
`high`), 1 when something does, and 2 on a configuration error, so the tool can
be used as a step in a CI pipeline.

## How the code is organised

```text
apiscan/
  spec.py        OpenAPI file -> list of operations (resolves local $ref, security inheritance)
  config.py      scan.yaml -> settings, and how each test user gets a token
  http.py        requests wrapper: base URL, delay, timeout, request counter
  checks/        one module per check, each with a run(ctx) function
  scanner.py     runs the checks and sorts the findings
  report.py      text, JSON and HTML output (HTML is auto-escaped)
demo/            the vulnerable/fixed notes API, its OpenAPI file and scan config
tests/           unit tests, and end-to-end tests against both demo versions
```

## Tests

```bash
pytest -q
```

The end-to-end tests start both versions of the demo API on a free local port
and assert that every planted flaw is found in the vulnerable one, and that
nothing above "info" is reported on the fixed one. The GitHub Actions workflow
runs the tests on Python 3.10 and 3.12 and uploads the two scan reports.

## Limitations

- OpenAPI 3 only, local `$ref` only, JSON bodies only, bearer tokens only.
- The `auth`, `bola` and `exposure` checks look at GET operations. Write
  operations are not replayed, so a broken ownership check on a DELETE or PUT
  is not detected.
- BOLA detection depends on the ids you list in the config. Objects you did not
  list are not tested.
- "No rate limiting observed" is based on 20 requests. An API that throttles
  after 100 attempts would still be reported.
- The sensitive-field check works on field names, so it can miss badly named
  fields and can flag harmless ones.
- No injection testing (SQL, command, SSRF) and no business-logic testing.
- Tested only against the bundled demo API.

## License

MIT, see [LICENSE](LICENSE).
