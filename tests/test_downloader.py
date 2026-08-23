"""Tests for downloader components."""

from __future__ import annotations

import httpx
import pytest
import respx

from techspecter.downloader.html_downloader import HtmlDownloader
from techspecter.downloader.http_client import AsyncHttpClient, BodyTooLargeError, HttpClientConfig
from techspecter.downloader.js_downloader import JsDownloader
from techspecter.exceptions import DownloaderError
from techspecter.models.discovery import ScriptResource


@pytest.mark.asyncio
@respx.mock
async def test_html_downloader_returns_decoded_document() -> None:
    """Verify HTML downloader decodes response content."""
    respx.get("https://example.com").mock(
        return_value=httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text="<html><body>ok</body></html>",
        )
    )

    async with AsyncHttpClient(HttpClientConfig(max_retries=1)) as client:
        downloader = HtmlDownloader(client)
        document = await downloader.download("https://example.com")

    assert document.status_code == 200
    assert "<html>" in document.content
    assert document.encoding == "utf-8"


@pytest.mark.asyncio
@respx.mock
async def test_js_downloader_downloads_all_scripts() -> None:
    """Verify JavaScript downloader fetches all unique scripts."""
    respx.get("https://example.com/a.js").mock(
        return_value=httpx.Response(
            200,
            headers={"content-type": "application/javascript"},
            text="console.log('a');\n//# sourceMappingURL=a.js.map",
        )
    )
    respx.get("https://example.com/b.js").mock(
        return_value=httpx.Response(
            200,
            headers={"content-type": "application/javascript"},
            text="console.log('b');",
        )
    )

    scripts = [
        ScriptResource(url="https://example.com/a.js", original_url="/a.js"),  # type: ignore[arg-type]
        ScriptResource(url="https://example.com/b.js", original_url="/b.js"),  # type: ignore[arg-type]
    ]

    async with AsyncHttpClient(HttpClientConfig(max_retries=1)) as client:
        downloader = JsDownloader(client)
        results = await downloader.download_all(scripts)

    assert len(results) == 2
    assert all(item.download_success for item in results)
    assert results[0].source_map_url == "https://example.com/a.js.map"


@pytest.mark.asyncio
@respx.mock
async def test_js_downloader_continues_after_failure() -> None:
    """Verify one failed download does not stop remaining downloads."""
    respx.get("https://example.com/a.js").mock(return_value=httpx.Response(404))
    respx.get("https://example.com/b.js").mock(
        return_value=httpx.Response(200, text="console.log('b');")
    )

    scripts = [
        ScriptResource(url="https://example.com/a.js", original_url="/a.js"),  # type: ignore[arg-type]
        ScriptResource(url="https://example.com/b.js", original_url="/b.js"),  # type: ignore[arg-type]
    ]

    async with AsyncHttpClient(HttpClientConfig(max_retries=1)) as client:
        downloader = JsDownloader(client)
        results = await downloader.download_all(scripts)

    assert results[0].download_success is False
    assert results[1].download_success is True


@pytest.mark.asyncio
@respx.mock
async def test_http_client_retries_retryable_status_codes() -> None:
    """Verify retryable HTTP status codes trigger another attempt."""
    route = respx.get("https://example.com/retry.js").mock(
        side_effect=[
            httpx.Response(503, text="unavailable"),
            httpx.Response(200, text="ok"),
        ]
    )

    async with AsyncHttpClient(HttpClientConfig(max_retries=2)) as client:
        response = await client.get("https://example.com/retry.js")

    assert response.status_code == 200
    assert route.call_count == 2


@pytest.mark.asyncio
@respx.mock
async def test_http_client_raises_after_exhausting_retries() -> None:
    """Verify DownloaderError is raised after all retries fail."""
    respx.get("https://example.com/fail.js").mock(return_value=httpx.Response(503, text="nope"))

    async with AsyncHttpClient(HttpClientConfig(max_retries=2)) as client:
        with pytest.raises(DownloaderError, match="Failed to download"):
            await client.get("https://example.com/fail.js")


@pytest.mark.asyncio
@respx.mock
async def test_get_honors_retry_after_header_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Retry-After seconds are honored but capped at retry_after_cap."""
    delays: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        delays.append(seconds)

    monkeypatch.setattr("techspecter.downloader.http_client.asyncio.sleep", fake_sleep)
    route = respx.get("https://example.com/rate-limited.js").mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "120"}),
            httpx.Response(200, text="ok"),
        ]
    )

    async with AsyncHttpClient(HttpClientConfig(max_retries=2)) as client:
        response = await client.get("https://example.com/rate-limited.js")

    assert response.status_code == 200
    assert route.call_count == 2
    assert delays == [5.0]


@pytest.mark.asyncio
@respx.mock
async def test_get_falls_back_to_backoff_without_retry_after(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify exponential backoff is used when Retry-After is absent."""
    delays: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        delays.append(seconds)

    monkeypatch.setattr("techspecter.downloader.http_client.asyncio.sleep", fake_sleep)
    route = respx.get("https://example.com/no-header.js").mock(
        side_effect=[
            httpx.Response(429),
            httpx.Response(200, text="ok"),
        ]
    )

    async with AsyncHttpClient(HttpClientConfig(max_retries=2)) as client:
        await client.get("https://example.com/no-header.js")

    assert route.call_count == 2
    assert delays == [1.0]


@pytest.mark.asyncio
@respx.mock
async def test_get_aborts_on_oversize_content_length_without_retry() -> None:
    """Verify oversized declared bodies abort immediately without retry burn."""
    route = respx.get("https://example.com/huge.js").mock(
        return_value=httpx.Response(200, headers={"Content-Length": str(64 * 1024 * 1024)})
    )

    async with AsyncHttpClient(HttpClientConfig(max_retries=3)) as client:
        with pytest.raises(BodyTooLargeError, match="size limit"):
            await client.get("https://example.com/huge.js", max_bytes=1024)

    assert route.call_count == 1


@pytest.mark.asyncio
@respx.mock
async def test_get_aborts_mid_stream_when_body_exceeds_cap() -> None:
    """Verify streamed bodies are aborted once accumulated size exceeds the cap."""
    async def stream_chunks() -> list[bytes]:
        return [b"x" * 1024] * 4

    respx.get("https://example.com/stream.js").mock(
        return_value=httpx.Response(
            200,
            headers={"content-type": "application/javascript"},
            content=b"y" * 4096,
        )
    )

    async with AsyncHttpClient(HttpClientConfig(max_retries=3)) as client:
        with pytest.raises(BodyTooLargeError, match="size limit"):
            await client.get("https://example.com/stream.js", max_bytes=2048)


@pytest.mark.asyncio
@respx.mock
async def test_get_within_limit_streams_successfully() -> None:
    """Verify bounded streaming returns full content when under the cap."""
    body = b"console.log('ok');"
    respx.get("https://example.com/small.js").mock(
        return_value=httpx.Response(
            200,
            headers={"content-type": "application/javascript"},
            content=body,
        )
    )

    async with AsyncHttpClient(HttpClientConfig(max_retries=1)) as client:
        response = await client.get("https://example.com/small.js", max_bytes=1024)

    assert response.status_code == 200
    assert response.content == body
