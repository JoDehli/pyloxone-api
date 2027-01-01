# CLAUDE.md

Notes for future sessions on this project. Do not record private data here
(no addresses, user names, credentials, or device details).

## Project

pyloxone-api is an asynchronous Python library for the WebSocket API of the
Loxone Miniserver (Gen 1 over `ws://`). It has no dependency on Home Assistant.
The Home Assistant integration uses it, but lives in a separate project.

- Python: `>=3.13`
- Dependencies: `aiohttp` (`>=3.11.12`), `websockets` (`>=14.0,<16`), `pycryptodome`
- License: AGPL-3.0-only (since version 0.4.0). Earlier releases were Apache-2.0.
- Public API: `pyloxone_api/__init__.py` (`__all__`). Everything else is internal.

## Commands

```bash
uv run --frozen pytest                       # tests; online tests are deselected
uv run --frozen pytest -m online <file>      # device tests, see below
./scripts/build                              # sdist and wheel into dist/
```

Lint: Ruff is not listed in `pyproject.toml`. The project already has several
existing findings (mostly E501). New files should be clean.

## Layout

- `src/pyloxone_api/connection.py`: the core. Connection, login, the `run()`
  supervisor, commands, tokens, preflight.
- `src/pyloxone_api/token_store.py`: the `TokenStore` protocol and validation of stored tokens.
- `src/pyloxone_api/structure_cache.py`: the `StructureCache` protocol (optional persistence of `LoxAPP3.json`).
- `src/pyloxone_api/const.py`, `exceptions.py`: constants and exceptions.
- `src/pyloxone_api/http_command.py`: encryption and reply parsing for `http_command` and `get_file` (pure functions).
- `src/pyloxone_api/loxone_http_client.py`: HTTP requests (bootstrap, structure file).
- `docs/CALLBACKS.md`, `docs/TOKEN-STORE.md`: public documentation.
- `release.md`: the release procedure.

## Working method

- Protect each change with a test that fails before the change. Then change
  the code until it passes.
- Do not commit or push unless the user explicitly asks. Commits carry the
  project's usual `Co-Authored-By` line.
- For questions about tokens and device commands, do not answer from memory.
  The Miniserver specification and the measured results below are the basis.
- Never write credentials, tokens, or device addresses into files, logs, test
  output, or commits.

## Device tests

- Run them only with explicit approval from the user.
- They run only with `-m online` and `PYLOXONE_LIVE=1`.
- Credentials come from the environment (`PYLOXONE_TEST_HOST`,
  `PYLOXONE_TEST_USER`, `PYLOXONE_TEST_PASSWORD`) or from `.env.live` in the
  project root. That file is git-ignored and must have mode 0600.
  Configuration lives in `tests/live_config.py`.
- Nothing may be switched on the device. `killtoken` only in the probe
  `tests/test_live_killtoken.py`, and only with approval.

## Measured results (Gen 1 Miniserver, firmware 17.x)

- `checktoken` with the cleartext token and PKCS#7 padding over `jdev/sys/enc`
  is answered with code 200. Zero-byte padding is not needed for this path.
- A token killed with `killtoken` is rejected by `authwithtoken` with 401.
- `killtoken` needs the cleartext token. A hashed token is rejected with 401.
- Two-step verification (TOTP, firmware 17.3): `getjwt` without a `method`
  argument is answered with LL code 468 ("client too old"). With
  `?method=totp` the answer is code 460 and
  `{"otp": {"methods": ["totp"], "default": "totp", "length": 6}}`, and the
  Miniserver closes the socket at once. `?method=totp&otp=<hash>` returns the
  token, where `hash` is the lowercase hex of HMAC-SHA256(hex-decoded
  `getkey2` key, digits of the code). The token is valid for about 90 days.
  `authwithtoken`, `checktoken` and `refreshjwt` then work without a code.
  The codes 460 to 473 come from the Miniserver's own web interface, not from
  the published spec. Only 460 and 468 were seen on the device.
- `getjwt` with `?method=totp` for a user without two-step verification returns
  a token as before (password login, firmware 17.3.12.11). The suffix is
  therefore sent for every user from 17.3.11.18 on; no special case is needed.
- The documentation mentions 404 for `authwithtoken`, but it has not been
  measured on the device. The library treats 404 like 401 (drop the token and log in again).
- Encrypted commands over HTTP (firmware 17.3.12.11, `http`): `jdev/sys/enc`
  with its own AES key per request (`?sk=`), zero-byte padding and
  `?autht={hash}&user={user}` inside the cipher is answered with 200. The hash
  uses a key from `jdev/sys/getkey` over HTTP. `gethistory` replies without an
  LL envelope there too.
- HTTP commands sent back to back slow the websocket replies of a Gen 1 down:
  median 25 ms instead of 10 ms, maximum 56 ms. One command (getkey included)
  takes about 170 ms.
- Icon files over the same HTTP request (firmware 17.3.12.11, `http`): an SVG
  from `IconsFilled/` is answered with 200 and the plain file, a missing one
  with HTTP status 404. It takes 0.3 to 0.5 s, and two requests at the same
  time wait for each other (0.4 and 0.8 s). The spec only documents the
  websocket for icons. PNG and uuid names were not tested on a device.

## Decisions

- 901 (maximum number of concurrent connections) is retried with the normal backoff.
- 4004 and 4005 (a user was changed) are retried. The reconnect logs in again;
  a changed password then fails with 401 there, which is final.
- LL code 423 (user disabled) is final, like close code 4006. 4003 is only a
  close code, not an LL code.
- 4007 (update) and 4008 (no event slots) use the normal backoff (at most 60 s).
  A fixed 300 s wait was dropped, because it delayed reconnects after an update.
- HTTP basic auth is sent as an `Authorization` header, not through the
  deprecated `auth=` parameter. The header is built once per client in
  `loxone_http_client.py`. `aiohttp.encode_basic_auth` is used when it exists
  (aiohttp 3.14 and later); older versions get the same header from the
  fallback. Keep the `getattr` lookup: do not remove it as duplicate code.
  A test guards this.
- Tokens are requested with permission 4 (app, long lived), as the spec
  advises for apps; `token_permission=2` keeps the old web token. Each client
  sends its own `client_uuid` (generated, saved with the token) instead of
  one hard-coded uuid for every installation.
- The Miniserver public key is pinned on first use (`public_key_pin`, saved
  with the token). Loxone does not publish its root certificate, so the
  chain check the spec describes is not possible; a different key later
  raises `LoxonePublicKeyMismatchError`, which is final.
- `http_command` encrypts only the request (`enc`, not `fenc`), over https too.
  It only reads the state of the websocket session, and an error reaches only
  the caller.
- `http_command` never sends a command twice. aiohttp repeats a dropped GET by
  itself; `get_quietly` in `loxone_http_client.py` stops that with a middleware
  (aiohttp 3.12 and later) and the lower case method name (3.11). Keep both.
  A test guards this.
- `get_file` only accepts names of icons, so an application cannot use it to
  send commands or read other files. It uses HTTP because every reply then
  belongs to its request; on the websocket a file comes without its name.
- The source distribution excludes internal notes (`[tool.hatch.build.targets.sdist]`).
  It takes untracked files too: in 0.9.1 a local code index was found in it
  before the upload. Look into the sdist before every release.
  Internal notes do not belong in the repository.

## Open items

- Keepalive: the rule "90 s without data means dead" has not been checked yet.
- `hasEventSlots` via `jdev/cfg/api` before connecting is implemented, but not
  yet used as the behavior for 4008.
- `http_command` with a real Energy Flow Monitor: form of the reply, and comma
  or semicolon between the uuids. Also not tested on a device: https.
- Request-response model (queue per keyword): benchmark first, then decide.
- The full handover with the history lives locally and is not in the repository.
