"""
Loxone constants

For more details about this component, please refer to the documentation at
https://github.com/JoDehli/pyloxone-api
"""

from __future__ import annotations

from typing import Final

RECONNECT_DELAY = 5  # base delay in seconds for the exponential backoff
RECONNECT_TRIES = 5  # number of tries before giving up on a bootstrap GET
MAX_RECONNECT_DELAY = 60  # cap on the per-attempt sleep, in seconds

# Loxone constants
# The structure file (LoxAPP3.json) arrives over the websocket and can be
# several megabytes on large installations, so the frame limit leaves room.
MAX_WEBSOCKET_MESSAGE_SIZE: Final = 32 * 1024 * 1024  # 32 MiB
# Size of the binary frame header (``WsBinHdr``): cBinType, cIdentifier,
# cInfo, cReserved and a 32-bit little-endian payload length.
MESSAGE_HEADER_SIZE: Final = 8
WEBSOCKET_CLOSE_TIMEOUT: Final = 10  # seconds to wait for a clean close
# Seconds without any inbound frame after which the websocket is considered
# stale. The Miniserver sends a KEEPALIVE roughly every KEEP_ALIVE_PERIOD
# (30) seconds, so this equals three missed keepalives. Needed because the
# ``websockets`` library's own ping/pong liveness check is disabled (see
# ``LoxoneConnection._build_websocket_options``) — the Loxone keepalive is
# the single liveness channel, and a half-open TCP connection (roaming,
# pulled cable, frozen Miniserver) would otherwise only be noticed when the
# TCP retransmit timeout fires, i.e. minutes later.
WEBSOCKET_READ_TIMEOUT: Final = 90
DELAY_CHECK_TOKEN_REFRESH: Final = 20
TIMEOUT: Final = 30
KEEP_ALIVE_PERIOD: Final = 30
# Seconds a session must last after its login before the next drop starts the
# reconnect backoff over. Shorter sessions keep backing off, otherwise a
# connection that is accepted and closed again would be retried every second.
STABLE_SESSION_SECONDS: Final = 300
THROTTLE_CHECK_TOKEN_STILL_VALID: Final = (
    90  # 90 * KEEP_ALIVE_PERIOD -> 43200 sek -> 6 h
)

IV_BYTES: Final = 16
AES_KEY_SIZE: Final = 32

SALT_BYTES: Final = 16
SALT_MAX_AGE_SECONDS: Final = 60 * 60
# The spec advises a new salt after every sent command (replay protection):
# a salt is used once, the next command carries ``nextSalt``.
SALT_MAX_USE_COUNT: Final = 1
# Seconds a secure command may wait for its getvisusalt reply. Older
# commands are dropped instead of being sent late (e.g. a gate opening
# minutes after the user gave up).
SECURED_COMMAND_TIMEOUT: Final = 30


# Token permission (spec, "List of permission bit-flags"): 2 = web, a short
# lived token for the web interface; 4 = app, a long lived token (weeks).
# A long-running client is an app, so 4 is the default. 2 remains available
# through ``LoxoneConnection(token_permission=2)``.
TOKEN_PERMISSION_WEB: Final = 2
TOKEN_PERMISSION_APP: Final = 4
TOKEN_PERMISSION: Final = TOKEN_PERMISSION_APP
# Text shown for the token in the Miniserver's token list ({info} of getjwt).
DEFAULT_CLIENT_INFO: Final = "pyloxone_api"

TOKEN_REFRESH_RETRY_COUNT: Final = 5
TOKEN_REFRESH_MAX_FAILURES: Final = 10  # consecutive failures before raising
# A stored token is used only with more than this many seconds left.
TOKEN_MIN_REMAINING_SECONDS: Final = 100
# token will be refreshed 1 day before its expiration date
TOKEN_REFRESH_SECONDS_BEFORE_EXPIRY: Final = (
    24 * 60 * 60
)  # 1 day --> Old. delete if new way is successful
MAX_REFRESH_DELAY: Final = 86400  # 60 * 60 * 24  # 1 day


LOXAPPPATH: Final = "/data/LoxAPP3.json"
# Websocket command for the structure file. Sent after the login; the reply
# is a text message that holds the JSON document itself (no LL envelope).
CMD_GET_STRUCTURE_FILE: Final = "data/LoxAPP3.json"
# Seconds to wait for the structure file on the websocket.
STRUCTURE_FILE_TIMEOUT: Final = 60
# Version of the structure file; equals its ``lastModified``.
CMD_GET_STRUCTURE_VERSION: Final = "jdev/sps/LoxAPPversion3"
# Seconds to wait for it. Without a reply the file is downloaded.
STRUCTURE_VERSION_TIMEOUT: Final = 10

# Commands to parts of one control, such as the circuits of a
# LightControllerV2, are sent one after the other: the controller keeps only
# some of those that arrive at the same moment. As in Loxone's web interface
# the next one follows this many seconds after the reply to the previous one.
CONTROL_COMMAND_GAP: Final = 0.02
# Seconds to wait for that reply before sending the next command anyway. With
# a fixed gap of 0.25 s no command was lost on a device.
CONTROL_REPLY_TIMEOUT: Final = 0.25

# Activity log of a control ("jdev/sps/io/<uuid>/gethistory"). Like the
# structure file, the reply is a bare JSON document: a list of entries.
CMD_CONTROL_HISTORY: Final = "jdev/sps/io/{}/gethistory"
# Seconds to wait for it.
CONTROL_HISTORY_TIMEOUT: Final = 10

# Note ("help text") of a control. The reply is the bare text itself.
CMD_CONTROL_NOTES: Final = "jdev/sps/io/{}/controlnotes"
# Seconds to wait for it.
CONTROL_NOTES_TIMEOUT: Final = 10

# Seconds for one ``http_command``: getkey and the command together.
HTTP_COMMAND_TIMEOUT: Final = 10

CMD_KEEP_ALIVE: Final = "keepalive"
CMD_GET_API_KEY: Final = "/jdev/cfg/apiKey"
# Preflight: ``hasEventSlots`` lives here (``local`` is read from apiKey).
CMD_GET_API_CONFIG: Final = "/jdev/cfg/api"
CMD_GET_PUBLIC_KEY: Final = "/jdev/sys/getPublicKey"
CMD_KEY_EXCHANGE: Final = "jdev/sys/keyexchange/"
CMD_GET_KEY: Final = "jdev/sys/getkey"
CMD_GET_KEY_AND_SALT: Final = "jdev/sys/getkey2"
CMD_REQUEST_TOKEN: Final = "jdev/sys/gettoken"
CMD_REQUEST_TOKEN_JSON_WEB: Final = "jdev/sys/getjwt"
CMD_AUTH_WITH_TOKEN: Final = "authwithtoken/"
CMD_REFRESH_TOKEN: Final = "jdev/sys/refreshtoken/"
CMD_REFRESH_TOKEN_JSON_WEB: Final = "jdev/sys/refreshjwt/"
CMD_KILL_TOKEN: Final = "jdev/sys/killtoken"
# Takes the cleartext token (not the hash). Only valid on an authenticated
# session; before login the Miniserver answers 400.
CMD_CHECK_TOKEN: Final = "jdev/sys/checktoken"
CMD_ENCRYPT_CMD: Final = "jdev/sys/enc/"
CMD_ENABLE_UPDATES: Final = "jdev/sps/enablebinstatusupdate"
CMD_GET_VISUAL_PASSWD: Final = "jdev/sys/getvisusalt/"

# LL envelope codes that mean "credentials rejected" (spec, Error-Codes):
# 401 = invalid user name or password, 423 = the user is disabled. Any
# other non-200 code is logged at WARNING and the auth flow continues.
# 4003 (blocked user) is a websocket close code, not an LL code; it is
# handled by ``FATAL_CLOSE_CODES`` in ``connection.py``.
LLRSP_UNAUTHORISED_CODES: Final = frozenset({401, 423})

# Two-step verification (Config 17.3, measured on firmware 17.3; not in the
# published spec). ``getjwt`` answers a user with two-step verification with
# one of these LL codes. 460 is the challenge: the client has to send the code.
# 468 means the client did not announce it knows the second step
# (``?method=...``). The others are failures of the second step.
TWO_STEP_CODE_REQUIRED: Final = 460
# Names as the Miniserver's own web interface calls them. 461, 462, 464 and 465
# belong to the e-mail method, which this library does not support.
TWO_STEP_CODE_NAMES: Final = {
    460: "code_required",
    461: "code_not_sent",
    462: "no_address",
    463: "wrong_code",
    464: "code_expired",
    465: "code_replaced",
    466: "locked",
    468: "client_too_old",
    469: "totp_no_time",
    470: "totp_blocked",
    471: "factors_unreadable",
    472: "setup_at_trust_source",
    473: "totp_pending",
}
LLRSP_TWO_STEP_CODES: Final = frozenset(TWO_STEP_CODE_NAMES)
# The ``method`` argument and the first firmware that knows it.
TWO_STEP_METHOD_TOTP: Final = "totp"
TWO_STEP_MIN_VERSION: Final = (17, 3, 11, 18)

DEFAULT_TOKEN_PERSIST_NAME: Final = "lox_token.cfg"
LOX_CONFIG: Final = "loxconfig"
