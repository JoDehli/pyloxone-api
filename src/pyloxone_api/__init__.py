"""Low-level async client for the Loxone Miniserver WebSocket API.

Public API: :class:`LoxoneConnection` (and its base class) plus the
exceptions below. Everything else is internal and may change between
releases.
"""

from .connection import LoxoneBaseConnection, LoxoneConnection
from .structure_cache import StructureCache
from .token_store import TokenStore
from .exceptions import (
    ConnectionFailure,
    HttpApiError,
    LoxoneAuthEscalatedError,
    LoxoneCommandError,
    LoxoneConnectionClosedOk,
    LoxoneConnectionError,
    LoxoneException,
    LoxoneHTTPStatusError,
    LoxoneMaxNumOfConnectionsError,
    LoxoneOutOfServiceException,
    LoxonePublicKeyMismatchError,
    LoxoneRemoteAccessDeniedError,
    LoxoneRemoteConnectDeniedError,
    LoxoneRemoteConnectError,
    LoxoneRequestError,
    LoxoneServiceUnAvailableError,
    LoxoneTimeOutError,
    LoxoneTokenError,
    LoxoneTwoStepError,
    LoxoneUnauthorisedError,
    LoxoneUnrecognizedCommandError,
    MessageError,
    ResponseError,
    UnauthorizedError,
)

__version__ = "0.9.0"

__all__ = [
    "ConnectionFailure",
    "HttpApiError",
    "LoxoneAuthEscalatedError",
    "LoxoneBaseConnection",
    "LoxoneCommandError",
    "LoxoneConnection",
    "LoxoneConnectionClosedOk",
    "LoxoneConnectionError",
    "LoxoneException",
    "LoxoneHTTPStatusError",
    "LoxoneMaxNumOfConnectionsError",
    "LoxoneOutOfServiceException",
    "LoxonePublicKeyMismatchError",
    "LoxoneRemoteAccessDeniedError",
    "LoxoneRemoteConnectDeniedError",
    "LoxoneRemoteConnectError",
    "LoxoneRequestError",
    "LoxoneServiceUnAvailableError",
    "LoxoneTimeOutError",
    "LoxoneTokenError",
    "LoxoneTwoStepError",
    "LoxoneUnauthorisedError",
    "LoxoneUnrecognizedCommandError",
    "MessageError",
    "ResponseError",
    "StructureCache",
    "TokenStore",
    "UnauthorizedError",
    "__version__",
]
