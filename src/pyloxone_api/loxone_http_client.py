"""
Component to create an interface to the Loxone Miniserver.

For more details about this component, please refer to the documentation at
https://github.com/JoDehli/pyloxone-api
"""

import asyncio
import base64
import logging
from contextlib import asynccontextmanager
from typing import AsyncIterator

import aiohttp
from yarl import URL

from .const import TIMEOUT
from .exceptions import (LoxoneMaxNumOfConnectionsError,
                         LoxoneServiceUnAvailableError,
                         LoxoneUnauthorisedError,
                         LoxoneUnrecognizedCommandError)

_LOGGER = logging.getLogger(__name__)


def _basic_auth_header(username: str, password: str) -> str:
    """Return the ``Authorization`` header value for HTTP basic auth (UTF-8).

    ``aiohttp.encode_basic_auth`` exists since aiohttp 3.14, where
    ``BasicAuth`` and the ``auth=`` parameter are deprecated. Older
    versions do not have it, so the same header is built here.
    """
    # Keep this lookup. aiohttp's own helper is used whenever the installed
    # version has it; the code below is only the fallback for aiohttp < 3.14.
    # Do not remove it as "duplicate code" (decided by the maintainer; see
    # "Decisions" in CLAUDE.md and
    # ``test_aiohttp_helper_is_used_when_available``).
    encode = getattr(aiohttp, "encode_basic_auth", None)
    if encode is not None:
        return encode(username, password, encoding="utf-8")
    if ":" in username:
        raise ValueError('A ":" is not allowed in login (RFC 7617#section-2)')
    credentials = f"{username}:{password}".encode("utf-8")
    return "Basic " + base64.b64encode(credentials).decode("ascii")


async def _do_not_repeat(request, handler):
    """aiohttp middleware: turn a dropped connection into an error that aiohttp
    does not answer with a second attempt."""
    try:
        return await handler(request)
    except (aiohttp.ClientOSError, aiohttp.ServerDisconnectedError) as err:
        name = type(err).__name__
    raise aiohttp.ClientConnectionError(name)


class LoxoneAsyncHttpClient:
    def __init__(
        self,
        url: str,
        username: str | None = None,
        password: str | None = None,
        scheme: str = "http",
        verify_ssl: bool = True,
        session: aiohttp.ClientSession = None,
    ):
        # Validate input parameters
        if not url:
            raise ValueError("URL cannot be empty")
        if (username is None) != (password is None):
            raise ValueError("Pass both username and password, or neither")
        if username is not None and not username:
            raise ValueError("Username cannot be empty")
        if password is not None and not password:
            raise ValueError("Password cannot be empty")
        if scheme not in ("http", "https"):
            raise ValueError(f"Invalid scheme '{scheme}'. Must be 'http' or 'https'")
        if not isinstance(verify_ssl, bool):
            raise ValueError("verify_ssl must be a boolean")
        # The credentials are fixed, so the header is built once. This also
        # rejects an invalid user name here instead of on the first request.
        # Without credentials no Authorization header is sent: the bootstrap
        # requests (apiKey, cfg/api, getPublicKey) need none, and the spec
        # says login information is never sent as plain text.
        self._auth_header: str | None = None
        if username is not None:
            try:
                self._auth_header = _basic_auth_header(username, password)
            except ValueError as err:
                raise ValueError(f"Username is not valid for HTTP basic auth: {err}") from err

        if session is None:
            self.session = aiohttp.ClientSession()
            self._own_session = True
        else:
            if session.closed:
                raise ValueError("Provided session is already closed")
            self.session = session
            self._own_session = False

        self.timeout = TIMEOUT
        self.base_url = f"{scheme}://{url}"
        self.scheme = scheme
        self.verify_ssl = verify_ssl
        self.username = username
        self.password = password
        self._closed = False

    @asynccontextmanager
    async def get(
        self, endpoint: str
    ) -> AsyncIterator[aiohttp.ClientResponse]:
        """Yield the ``aiohttp.ClientResponse`` for ``endpoint``.

        The response is yielded inside an ``async with`` block that
        wraps the underlying ``self.session.get(...)`` call, so the
        aiohttp response and its connection-pool slot are released
        as soon as the caller exits the block — no leaks, no manual
        ``response.close()`` calls. Non-200 statuses raise before the
        yield (see :meth:`_handle_error`); the caller's body-read
        inside the ``async with`` is therefore guaranteed to be on a
        200-status response.
        """
        if self._closed:
            raise RuntimeError("HTTP client has been closed")

        if not endpoint:
            raise ValueError("Endpoint cannot be empty")

        if not endpoint.startswith("/"):
            _LOGGER.warning(f"Endpoint '{endpoint}' should start with '/'")
            endpoint = f"/{endpoint}"

        url = f"{self.base_url}{endpoint}"
        _LOGGER.debug(f"Making GET request to: {url}")
        request_kwargs = {
            "timeout": aiohttp.ClientTimeout(total=self.timeout),
        }
        if self._auth_header is not None:
            request_kwargs["headers"] = {"Authorization": self._auth_header}
        if self.scheme == "https":
            request_kwargs["ssl"] = self.verify_ssl

        try:
            # ``async with`` releases the aiohttp response and its
            # connection-pool slot on block exit. The caller reads
            # ``response.content`` inside the block and may also use
            # ``response.url`` (e.g. for the Cloud-DNS redirect
            # detection in ``connection.py``).
            async with self.session.get(url, **request_kwargs) as response:
                if response.status != 200:
                    await self._handle_error(response)
                yield response

        except asyncio.TimeoutError as err:
            # Transient: the caller retries and reports it once.
            _LOGGER.debug("Timeout error for %s", url)
            raise TimeoutError(
                f"Request to {url} timed out after {self.timeout} seconds"
            ) from err

        # The previous implementation listed seven specific
        # ``aiohttp.ClientError`` subclasses (ClientConnectionError,
        # ClientConnectorError, ClientSSLError, ClientProxyConnectionError,
        # ServerDisconnectedError, ClientPayloadError,
        # ClientResponseError) — all of which are subclasses of
        # ``ClientError`` and produced the same ERROR-log + re-raise
        # pattern. They are subsumed by the single ``ClientError``
        # handler below.
        except aiohttp.ClientError as err:
            # Transient: the caller retries and reports it once.
            _LOGGER.debug("HTTP client error for %s: %s", url, err)
            raise ConnectionError(
                f"Failed to connect to Loxone Miniserver at {url}: {err}"
            ) from err

        except (
            LoxoneUnauthorisedError,
            LoxoneUnrecognizedCommandError,
            LoxoneServiceUnAvailableError,
            LoxoneMaxNumOfConnectionsError,
        ):
            # Re-raise Loxone-specific errors without wrapping — these
            # are raised inside ``_handle_error`` and are meaningful
            # to the caller (e.g. supervisor reload on
            # ``LoxoneUnauthorisedError``).
            raise

        except Exception as err:
            _LOGGER.exception(f"Unexpected error during GET request to {url}")
            raise RuntimeError(
                f"Unexpected error during HTTP request: {err}"
            ) from err

    async def get_quietly(self, path: str) -> tuple[int, bytes]:
        """GET ``path`` once and return status and body, for any status.

        For requests that carry secrets: unlike :meth:`get`, nothing is
        logged, and aiohttp's errors (which can contain the URL) pass
        through, so the caller must not log them. ``path`` goes out exactly
        as given, it must already be percent-encoded. Redirects are not
        followed. The caller sets the time limit.
        """
        # aiohttp repeats a GET by itself when the connection drops without a
        # reply. A command must not run twice, so both ways to stop that are
        # used: a middleware (aiohttp 3.12 and later) and the method name in
        # lower case, which 3.11 sends as "GET" but does not repeat. See
        # ``test_a_dropped_request_is_not_repeated``.
        options = {}
        if hasattr(aiohttp, "ClientHandlerType"):
            options["middlewares"] = (_do_not_repeat,)
        async with self.session.request(
            "get",
            URL(f"{self.base_url}{path}", encoded=True),
            allow_redirects=False,
            ssl=self.verify_ssl,
            **options,
        ) as response:
            return response.status, await response.read()

    async def close(self):
        if self._closed:
            _LOGGER.warning("HTTP client is already closed")
            return

        try:
            if self._own_session and not self.session.closed:
                await self.session.close()
            self._closed = True
            _LOGGER.debug("HTTP client closed successfully")
        except Exception as err:
            _LOGGER.error(f"Error closing HTTP client: {err}")
            self._closed = True
            raise RuntimeError(f"Failed to close HTTP session: {err}") from err

    @staticmethod
    async def _handle_error(response):
        content = None

        try:
            # Try to read content with timeout protection
            try:
                content = await asyncio.wait_for(response.content.read(), timeout=5.0)
                content = content.decode("utf-8", errors="replace")
            except asyncio.TimeoutError:
                _LOGGER.warning("Timeout reading error response content")
                content = "<timeout reading response>"
            except UnicodeDecodeError as err:
                _LOGGER.warning(f"Failed to decode response content: {err}")
                content = "<binary content>"
            except Exception as err:
                _LOGGER.warning(f"Error reading response content: {err}")
                content = f"<error reading content: {err}>"

        except Exception as err:
            _LOGGER.error(f"Critical error handling response: {err}")
            content = "<unavailable>"

        # Handle specific HTTP status codes
        if response.status == 400:
            _LOGGER.error(f"Bad Request (400): {content}")
            raise ValueError(f"Bad request to Loxone Miniserver: {content}")

        elif response.status == 401:
            _LOGGER.error(f"Unauthorized (401): {content}")
            err = LoxoneUnauthorisedError(f"Unauthorized: {content}")
            err.response = response
            raise err

        elif response.status == 423:
            _LOGGER.error(f"User disabled (423): {content}")
            err = LoxoneUnauthorisedError(f"User is disabled: {content}")
            err.response = response
            raise err

        elif response.status == 403:
            _LOGGER.error(f"Forbidden (403): {content}")
            raise PermissionError(f"Access forbidden: {content}")

        elif response.status == 404:
            _LOGGER.error(f"Not Found (404): {content}")
            err = LoxoneUnrecognizedCommandError(f"Unrecognized command: {content}")
            err.response = response
            raise err

        elif response.status == 408:
            _LOGGER.error(f"Request Timeout (408): {content}")
            raise TimeoutError(f"Request timeout: {content}")

        elif response.status == 429:
            _LOGGER.error(f"Too Many Requests (429): {content}")
            raise RuntimeError(f"Rate limit exceeded: {content}")

        elif response.status == 500:
            _LOGGER.error(f"Internal Server Error (500): {content}")
            raise RuntimeError(f"Miniserver internal error: {content}")

        elif response.status == 502:
            _LOGGER.error(f"Bad Gateway (502): {content}")
            raise ConnectionError(f"Bad gateway: {content}")

        elif response.status == 503:
            _LOGGER.error(f"Service Unavailable (503): {content}")
            err = LoxoneServiceUnAvailableError(
                f"Service Unavailable; The Miniserver is restarting and not ready for requests: {content}"
            )
            err.response = response
            raise err

        elif response.status == 504:
            _LOGGER.error(f"Gateway Timeout (504): {content}")
            raise TimeoutError(f"Gateway timeout: {content}")

        elif response.status == 901:
            _LOGGER.error(f"Max Connections (901): {content}")
            err = LoxoneMaxNumOfConnectionsError(
                f"Maximum number of allowed concurrent connections reached: {content}"
            )
            err.response = response
            raise err

        else:
            # Generic error for any other status code
            _LOGGER.error(f"HTTP Error {response.status}: {content}")
            raise RuntimeError(f"HTTP error {response.status}: {content}")

    # def __enter__(self):
    #     raise RuntimeError("Use 'async with' to create an AsyncHttpClient instance")
    #
    # def __exit__(self, exc_type, exc_value, traceback):
    #     pass
