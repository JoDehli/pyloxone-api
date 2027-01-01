# pyloxone-api

A Python API for communicating with a [Loxone](https://www.loxone.com) Miniserver.

![PyPI - Python Version](https://img.shields.io/pypi/pyversions/pyloxone-api?style=flat-square)
![PyPI - License](https://img.shields.io/pypi/l/pyloxone-api?style=flat-square)
[![PyPI](https://img.shields.io/pypi/v/pyloxone-api?style=flat-square)](https://pypi.python.org/pypi/pyloxone-api/)

Low-level asynchronous client for the **Loxone Miniserver** WebSocket API.
It handles the HTTP bootstrap, WebSocket connection, authentication
(token and key exchange), commands and state events. It has no dependency
on Home Assistant.

Used by the [PyLoxone](https://github.com/JoDehli/PyLoxone) Home Assistant
integration.

## Installation

```bash
pip install pyloxone-api
```

Requires Python 3.13 or newer.

## Usage

```python
from pyloxone_api import LoxoneConnection, LoxoneException

connection = LoxoneConnection(host, username, password, port=8080)
```

### How a connection starts

1. HTTP: `jdev/cfg/apiKey`, `jdev/cfg/api` and the public key. These
   requests need no login, so no credentials are sent with them.
2. `open()` loads the structure file (`LoxAPP3.json`) on a short websocket
   session: key exchange, login with the token (or the password hash, if
   there is no usable token), `data/LoxAPP3.json`, close. After `open()`,
   `connection.structure_file` is filled.
3. `start_listening()` / `run()` open the websocket for listening, log in
   and enable state updates. After a reconnect the structure file is loaded
   again on that session, after the login and before `"connected"`, unless
   `jdev/sps/LoxAPPversion3` shows that it is unchanged.

If the Miniserver cannot be reached, `open()` tries each HTTP request five
times, with growing pauses (over a minute in total). When a user is waiting,
for example in a login form, use `open(max_tries=1)`: it fails after the first
attempt. The value holds for this call only; reconnects keep five tries.

### Keeping the token between runs

A token lets the library log in without the password. To keep it across
restarts, pass a `token_store` object that saves and loads the token. The
library never writes files itself. See [Saving the token](https://github.com/JoDehli/pyloxone-api/blob/main/docs/TOKEN-STORE.md)
for the protocol, the stored format and a JSON-file example.

```python
connection = LoxoneConnection(host, username, password, token_store=my_store)
```

### Connecting with the token only

Once a valid token is stored, the password is no longer needed. Pass an
empty password together with the `token_store`:

```python
connection = LoxoneConnection(host, username, "", token_store=my_store)
```

The empty password is accepted only when a `token` or a `token_store` is
given. Without a usable token the library cannot log in: it raises
`LoxoneUnauthorisedError` before opening a websocket, so the caller can ask
for the password again. Refreshing the token (`refreshjwt`) needs no
password either, and every new token is handed to the token store together
with the public key pin.

### Two-step verification (TOTP)

A user with two-step verification (Loxone Config 17.3 and later, firmware
17.3.11.18 and later) needs a one-time code from an authenticator app for the
first login. Only the TOTP method is supported. Connect without a code first;
the library raises `LoxoneTwoStepError` with `otp_required` set, then connect
again with the six digits:

```python
try:
    await LoxoneConnection(host, username, password).open()
except LoxoneTwoStepError as err:
    if not err.otp_required:
        raise  # wrong code, blocked, not set up: see err.code
    code = input("Code: ")
    connection = LoxoneConnection(host, username, password, otp=code)
    await connection.open()
```

The code is used once. The token that comes back is valid for about 90 days
and is refreshed (`refreshjwt`) and reused (`authwithtoken`) without a code,
so a stored token keeps the connection running. A code is only needed again
if the token is lost or the Miniserver revokes it. `LoxoneTwoStepError` is a
`LoxoneUnauthorisedError`, so `run()` does not retry it. `err.code` is the
Miniserver's code (463 is a wrong code); `pyloxone_api.const.TWO_STEP_CODE_NAMES`
names them all.

### Remote Connect

To reach a Miniserver through Loxone Remote Connect, pass
`connect.loxonecloud.com/<serial number>` as the host. Before every
connection the library asks `connect.loxonecloud.com` where the Miniserver
is reachable (spec V17.0) and connects there over HTTPS/WSS. The deprecated
`dns.loxonecloud.com/<serial number>` is accepted and resolved the same way.

```python
connection = LoxoneConnection("connect.loxonecloud.com/504F94A23DB1", username, password)
```

Loxone may refuse to give out the address, e.g. when remote access is
only permitted for the Loxone App and Loxone Config. The library then raises
`LoxoneRemoteConnectDeniedError` (final, with the service's status in
`code`); temporary failures raise `LoxoneRemoteConnectError`, which `run()`
retries.

### Activity log of a control

```python
entries = await connection.get_control_history(control_uuid)
```

Returns the list the Miniserver keeps for a control with history
(`details.hasHistory` in the structure file): time (`ts`, Unix time),
`what` happened, its `impacts` and who or what triggered it. Entries can
contain user names.

### Note of a control

```python
text = await connection.get_control_notes(control_uuid)
```

The note ("help text") of a control with `hasControlNotes` in the
structure file, as plain text.

### Command over HTTP with a reply

```python
values = await connection.http_command(control_uuid, "getNodeValue/day/uuid1,uuid2")
```

Sends a command to a control and returns the reply, for values the
Miniserver only delivers on request. It is a separate HTTP request next to
the websocket, so websocket commands and state updates go on meanwhile.

- **Connection**: the websocket must be logged in, because its token is used.
  Before the login, during a reconnect and after `close()` nothing is sent.
- **Security**: every command fetches a new key and sends a hash of the
  token, inside an encrypted command. The password is never sent, the user
  name only encrypted. The reply is not encrypted by the command: over
  `http://` it is readable in the network, over `https://` TLS protects it.
- **Command text**: pass plain text. Special characters are percent-encoded
  (UTF-8) by the library, so do not encode them yourself.
- **Result**: a JSON object or list becomes a `dict` or `list`, also when the
  Miniserver sends it as a string. Everything else is a `str`, numbers too
  (`"1"`).
- **Limits**: one request at a time, further calls wait. Each request may
  take 10 seconds, not counting the wait.
- **Polling**: while the Miniserver works on a request, it answers the
  websocket a little later (measured on a Gen 1: about 25 ms instead of
  10 ms). Do not poll more often than needed, for example once a minute, and
  ask for several uuids in one command.

Errors reach only the caller. The connection and the token stay as they are,
and nothing is retried:

| Exception | Meaning |
| --- | --- |
| `LoxoneConnectionError` | not logged in, or a network error |
| `LoxoneTokenError` | no valid token |
| `LoxoneTimeOutError` | no reply within 10 seconds |
| `LoxoneCommandError` | the Miniserver refused; see `code` (401, 403, 404, ...) |
| `LoxoneRequestError` | the reply cannot be used |

`LoxoneTokenError` is a subclass of `LoxoneRequestError`. If you poll, stop
after code 401: too many failed logins can block the user.

### Icon file

```python
data = await connection.get_file("IconsFilled/house.svg")
```

Downloads an icon and returns its content as `bytes`. The path is the name
from the structure file (`defaultIcon` of a control, `image` of a room or
category); anything that is not the name of an icon raises `ValueError`.

The request works like `http_command`, with the same conditions, limits and
exceptions. A file that does not exist is a `LoxoneCommandError` with code 404.

- **Time**: icons are downloaded one after the other, about 0.4 seconds each
  (measured on firmware 17.3 over `http://`). Load only the icons you need.
- **Cache**: keep the result, the library does not.
- **Content**: it is not checked. An uploaded icon can be a PNG, and an SVG can
  contain a script, so clean it before you put it into a web page.

The public API is exported from `pyloxone_api` (see `__all__`).
Everything else is internal and may change between releases.

Version 0.3.0 is a complete rewrite of the 0.2.x series and is not
API-compatible with it.

## Documentation

- [Callbacks](https://github.com/JoDehli/pyloxone-api/blob/main/docs/CALLBACKS.md): what the library calls back into, when, and what happens on errors.
- [Saving the token](https://github.com/JoDehli/pyloxone-api/blob/main/docs/TOKEN-STORE.md): keep the login token between restarts with `token_store`.
- [Caching the structure file](https://github.com/JoDehli/pyloxone-api/blob/main/docs/STRUCTURE-CACHE.md): skip downloading an unchanged `LoxAPP3.json` after a restart.
- [Live web view](https://github.com/JoDehli/pyloxone-api/blob/main/dev_tools/README.md): a developer tool that shows a Miniserver's structure and live values in the browser.

## Development

We use [uv](https://docs.astral.sh/uv/) for environments and builds,
and [pytest](https://pytest.org) for tests.

```bash
uv sync --group dev        # create .venv with the package and dev tools
uv run pytest              # tests; online tests are skipped by default
uv run pytest -m online    # online tests, need a live Miniserver
```

Online tests can make a Miniserver behave oddly. Run them only against a
Miniserver you can afford to disturb.

Build the sdist and wheel into `dist/`:

```bash
./scripts/build
```

## License

AGPL-3.0-only, see [LICENSE](https://github.com/JoDehli/pyloxone-api/blob/main/LICENSE).
