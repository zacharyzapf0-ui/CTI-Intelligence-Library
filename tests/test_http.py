import copy

import httpx
import pytest

from cti_mcp.sources import http as source_http


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return copy.deepcopy(self.payload)


class FakeClient:
    def __init__(self, payload):
        self.payload = payload
        self.calls = 0

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        return None

    async def get(self, url, headers=None, params=None):
        self.calls += 1
        return FakeResponse(self.payload)


@pytest.mark.asyncio
async def test_get_json_caches_successful_responses(monkeypatch):
    source_http._CACHE.clear()
    fake = FakeClient({"items": [1]})
    monkeypatch.setattr(source_http, "client", lambda: fake)

    first = await source_http.get_json(
        "https://example.test/feed",
        headers={"X-API-KEY": "account-one"},
        cache_ttl_seconds=60,
    )
    first["items"].append(2)
    second = await source_http.get_json(
        "https://example.test/feed",
        headers={"X-API-KEY": "account-one"},
        cache_ttl_seconds=60,
    )
    third = await source_http.get_json(
        "https://example.test/feed",
        headers={"X-API-KEY": "account-two"},
        cache_ttl_seconds=60,
    )

    assert fake.calls == 2
    assert second == {"items": [1]}
    assert third == {"items": [1]}


@pytest.mark.asyncio
async def test_get_json_normalizes_upstream_http_errors(monkeypatch):
    class FailingResponse:
        def raise_for_status(self):
            request = httpx.Request("GET", "https://example.test/feed")
            response = httpx.Response(429, request=request)
            raise httpx.HTTPStatusError("too many requests", request=request, response=response)

    class FailingClient(FakeClient):
        async def get(self, url, headers=None, params=None):
            return FailingResponse()

    monkeypatch.setattr(source_http, "client", lambda: FailingClient({}))
    with pytest.raises(source_http.UpstreamSourceError) as error:
        await source_http.get_json(
            "https://example.test/feed",
            params={"token": "not-a-secret-to-log"},
            cache_ttl_seconds=0,
        )

    assert error.value.code == "rate_limited"
    assert error.value.status_code == 429
    assert "not-a-secret-to-log" not in str(error.value)
