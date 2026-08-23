"""Reusable asynchronous HTTP client for TechSpecter."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field

import httpx

from techspecter.exceptions import DownloaderError

logger = logging.getLogger(__name__)

DEFAULT_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({408, 429, 500, 502, 503, 504})


@dataclass(slots=True)
class HttpClientConfig:
    """Configuration for the asynchronous HTTP client.

    Attributes:
        timeout: Read timeout in seconds (connect/write/pool have separate bounds).
        user_agent: Default User-Agent header value.
        max_retries: Maximum retry attempts for retryable failures.
        follow_redirects: Whether to follow HTTP redirects.
        headers: Additional default request headers.
        connect_timeout: Connect-phase timeout in seconds.
        write_timeout: Write-phase timeout in seconds.
        pool_timeout: Connection-pool acquisition timeout in seconds.
        retry_after_cap: Upper bound in seconds for Retry-After driven delays.
        max_connections: Optional total connection-pool cap applied to the
            real httpx client; ignored when ``None``.
        max_keepalive_connections: Optional keep-alive pool cap; defaults to
            ``max_connections`` when omitted.
    """

    timeout: float = 30.0
    user_agent: str = "TechSpecter/0.2.0"
    max_retries: int = 3
    follow_redirects: bool = True
    headers: dict[str, str] = field(default_factory=dict)
    connect_timeout: float = 5.0
    write_timeout: float = 10.0
    pool_timeout: float = 5.0
    retry_after_cap: float = 5.0
    max_connections: int | None = None
    max_keepalive_connections: int | None = None


class BodyTooLargeError(DownloaderError):
    """Raised when a response body exceeds the configured size limit."""


SIZE_LIMIT_MESSAGE = "File exceeds configured size limit"


class AsyncHttpClient:
    """Reusable ``httpx.AsyncClient`` wrapper with retry support."""

    def __init__(self, config: HttpClientConfig | None = None) -> None:
        """Initialize the HTTP client.

        Args:
            config: Optional client configuration. Uses defaults when omitted.
        """
        self._config = config or HttpClientConfig()
        default_headers = {"User-Agent": self._config.user_agent}
        default_headers.update(self._config.headers)
        timeout = httpx.Timeout(
            connect=self._config.connect_timeout,
            read=self._config.timeout,
            write=self._config.write_timeout,
            pool=self._config.pool_timeout,
        )
        limits: httpx.Limits | None = None
        if self._config.max_connections is not None:
            keepalive = (
                self._config.max_keepalive_connections
                if self._config.max_keepalive_connections is not None
                else self._config.max_connections
            )
            limits = httpx.Limits(
                max_connections=self._config.max_connections,
                max_keepalive_connections=keepalive,
            )
        client_kwargs: dict[str, object] = {
            "timeout": timeout,
            "follow_redirects": self._config.follow_redirects,
            "headers": default_headers,
        }
        if limits is not None:
            client_kwargs["limits"] = limits
        self._client = httpx.AsyncClient(**client_kwargs)

    async def __aenter__(self) -> AsyncHttpClient:
        """Enter the async context manager."""
        return self

    async def __aexit__(self, *args: object) -> None:
        """Exit the async context manager and close the client."""
        await self.close()

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        await self._client.aclose()

    def _retry_after_delay(self, response: httpx.Response, attempt: int) -> float:
        """Compute retry delay for a rate-limited response.

        Honors an integer-seconds ``Retry-After`` header (capped at
        ``retry_after_cap``); falls back to exponential backoff otherwise.
        """
        raw = response.headers.get("retry-after")
        if raw is not None:
            try:
                seconds = float(int(raw.strip()))
            except ValueError:
                seconds = None
            if seconds is not None and seconds > 0:
                return min(seconds, self._config.retry_after_cap)
        return min(2 ** (attempt - 1), 8)

    async def _get_bounded(self, url: str, headers: dict[str, str] | None, max_bytes: int) -> httpx.Response:
        """Stream a GET response, aborting once the body exceeds *max_bytes*."""
        async with self._client.stream("GET", url, headers=headers) as response:
            content_length = response.headers.get("content-length")
            if content_length is not None:
                try:
                    declared = int(content_length.strip())
                except ValueError:
                    declared = None
                if declared is not None and declared > max_bytes:
                    raise BodyTooLargeError(SIZE_LIMIT_MESSAGE)
            chunks: list[bytes] = []
            total = 0
            async for chunk in response.aiter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    raise BodyTooLargeError(SIZE_LIMIT_MESSAGE)
                chunks.append(chunk)
            response._content = b"".join(chunks)
            return response

    async def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        max_bytes: int | None = None,
    ) -> httpx.Response:
        """Perform an HTTP GET request with retry logic.

        Args:
            url: Target URL.
            headers: Optional per-request headers merged with defaults.
            max_bytes: Optional body-size cap. When set the response is
                streamed and ``BodyTooLargeError`` is raised as soon as the
                declared or accumulated size exceeds the cap.

        Returns:
            Successful ``httpx.Response`` instance.

        Raises:
            BodyTooLargeError: When the response body exceeds *max_bytes*.
            DownloaderError: If all retry attempts fail.
        """
        last_error: Exception | None = None

        for attempt in range(1, self._config.max_retries + 1):
            delay = min(2 ** (attempt - 1), 8)
            try:
                logger.debug("GET %s (attempt %d/%d)", url, attempt, self._config.max_retries)
                if max_bytes is not None:
                    return await self._get_bounded(url, headers, max_bytes)
                response = await self._client.get(url, headers=headers)
                if response.status_code in DEFAULT_RETRYABLE_STATUS_CODES:
                    if response.status_code in {429, 503}:
                        delay = self._retry_after_delay(response, attempt)
                    msg = f"Retryable HTTP status {response.status_code} for {url}"
                    raise DownloaderError(msg)
                return response
            except BodyTooLargeError:
                raise
            except (httpx.HTTPError, DownloaderError) as exc:
                last_error = exc
                logger.warning(
                    "Request failed for %s on attempt %d/%d: %s",
                    url,
                    attempt,
                    self._config.max_retries,
                    exc,
                )
                if attempt < self._config.max_retries:
                    await asyncio.sleep(delay)

        msg = f"Failed to download {url} after {self._config.max_retries} attempts."
        raise DownloaderError(msg) from last_error

    @property
    def config(self) -> HttpClientConfig:
        """Return the active client configuration."""
        return self._config

    @property
    def raw_client(self) -> httpx.AsyncClient:
        """Return the underlying ``httpx.AsyncClient`` instance."""
        return self._client
