"""
Component to create an interface to the Loxone Miniserver.

For more details about this component, please refer to the documentation at
https://github.com/JoDehli/pyloxone-api
"""


class LoxoneException(Exception):
    """Base class for all Loxone Exceptions"""

    response = None


class LoxoneOutOfServiceException(Exception):
    """Raised when the Miniserver goes down for a reboot"""


class LoxoneConnectionClosedOk(Exception):
    """Raised when websocket ClosedOk received. Should we reconnect?"""


class LoxoneConnectionError(Exception):
    """Raised the network connection is interrupted"""


class LoxoneNoEventSlotsError(LoxoneConnectionError):
    """The Miniserver reports ``hasEventSlots: false`` (no free event slot).

    Retryable with the normal backoff of ``run()``, like close code 4008.
    """


class LoxoneRemoteAccessDeniedError(LoxoneException):
    """``local_only=True`` and the Miniserver answers as a remote connection.

    Final: ``run()`` does not retry it.
    """


class LoxoneRemoteConnectError(LoxoneConnectionError):
    """Remote Connect could not tell where the Miniserver is (yet).

    Retryable: a relay hiccup, a Miniserver restart or a lost tunnel
    resolve themselves. ``code`` is the status of the Remote Connect
    service, if there was one.
    """

    def __init__(self, message: str = "", *, code: int | None = None) -> None:
        super().__init__(message)
        self.code = code


class LoxoneRemoteConnectDeniedError(LoxoneException):
    """Remote Connect refused to give out the Miniserver's address.

    Final: ``run()`` does not retry it. Loxone answers 403 / 418 e.g. when
    remote access is only permitted for the Loxone App and Loxone Config,
    409 for an unsecure password, 400 for an invalid serial number.
    """

    def __init__(self, message: str = "", *, code: int | None = None) -> None:
        super().__init__(message)
        self.code = code


class LoxonePublicKeyMismatchError(LoxoneException):
    """The Miniserver presented another public key than the pinned one.

    Final: ``run()`` does not retry it. Either the Miniserver was replaced
    or reset, or someone in the network answers in its place. After
    checking, connect with the new pin (``public_key_pin=``) or without the
    stored one.
    """


class LoxoneHTTPStatusError(LoxoneException):
    """An exception indicating an unusual http response from the miniserver"""


class LoxoneRequestError(LoxoneException):
    """An exception raised during an http request"""


class LoxoneUnauthorisedError(LoxoneRequestError):
    """Unauthorised web request. Incorrect credentials"""


class LoxoneTwoStepError(LoxoneUnauthorisedError):
    """The Miniserver wants a second factor, or refused the one it got.

    Raised for the two-step codes 460 to 473 in the answer to ``getjwt``.
    Final: ``run()`` does not retry it, because a retry cannot supply a code.

    ``code`` is the LL code. ``otp_required`` is True for 460: the login
    needs a code, so connect again with ``otp=``. ``methods`` and
    ``length`` describe what the Miniserver accepts (for example
    ``["totp"]`` and ``6``); both are empty or None when it did not say.
    Other codes mean the code was wrong (463), expired, or blocked, or that
    the user is not set up for it. ``const.TWO_STEP_CODE_NAMES`` maps each
    code to a short name. Only the TOTP method is supported.
    """

    def __init__(
        self,
        message: str = "",
        *,
        code: int,
        methods: list[str] | None = None,
        default: str | None = None,
        length: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.methods = list(methods or [])
        self.default = default
        self.length = length

    @property
    def otp_required(self) -> bool:
        return self.code == 460


class LoxoneTokenError(LoxoneRequestError):
    """Unauthorised web request. Incorrect credentials"""


class LoxoneAuthEscalatedError(LoxoneException):
    """Raised after TOKEN_REFRESH_MAX_FAILURES consecutive failures.

    Deliberately NOT a ``LoxoneTokenError`` subclass: the supervisor
    retries plain token errors (that is the token-expiry self-heal
    path, where a reconnect re-authenticates with the password), but
    this one has to be escalated — retrying it forever would hide a
    persistently failing refresh from the user.
    """


class LoxoneCommandError(LoxoneException):
    """An exception raised when a command is sent to the miniserver"""

    def __init__(self, code: int, message: str) -> None:
        self.code = code
        self.message = message

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"


class LoxoneTimeOutError(LoxoneException):
    """An exception indicating an unusual http response from the miniserver"""


class LoxoneServiceUnAvailableError(LoxoneRequestError):
    """Service Unavailable; The Miniserver is restarting and not ready for requests"""


class LoxoneMaxNumOfConnectionsError(LoxoneRequestError):
    """Maximum number of allowed concurrent connections reached"""


class LoxoneUnrecognizedCommandError(LoxoneRequestError):
    """Unrecognized command"""


class ConnectionFailure(Exception):
    """Error during connection."""

    pass


class UnauthorizedError(ConnectionFailure):
    """Error from ms.channel.unauthorized event."""

    pass


class ResponseError(Exception):
    """Error in response."""

    pass


class HttpApiError(Exception):
    """Error using HTTP API."""

    pass


class MessageError(Exception):
    """Error from ms.error event."""

    pass
