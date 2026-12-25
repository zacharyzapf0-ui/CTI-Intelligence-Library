import httpx
import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from cti_mcp.auth import BearerKeyMiddleware


async def ok(request):
    return JSONResponse({"status": "ok"})


def make_client(app):
    protected = Starlette(
        routes=[
            Route("/data", ok, methods=["GET"]),
            Route("/healthz", ok, methods=["GET"]),
        ]
    )
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=BearerKeyMiddleware(
                protected,
                frozenset({"test-secret"}),
                max_requests_per_minute=1,
            )
        ),
        base_url="http://test",
    )


@pytest.mark.asyncio
async def test_bearer_key_is_required():
    async with make_client(None) as client:
        response = await client.get("/data")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.asyncio
async def test_valid_bearer_key_and_rate_limit():
    async with make_client(None) as client:
        first = await client.get("/data", headers={"Authorization": "Bearer test-secret"})
        second = await client.get("/data", headers={"Authorization": "Bearer test-secret"})
    assert first.status_code == 200
    assert second.status_code == 429
    assert second.headers["retry-after"]


@pytest.mark.asyncio
async def test_health_check_is_public():
    async with make_client(None) as client:
        response = await client.get("/healthz")
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_missing_server_keys_disables_http_transport():
    protected = Starlette(routes=[Route("/data", ok, methods=["GET"])])
    app = BearerKeyMiddleware(protected, frozenset())
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        response = await client.get("/data")
    assert response.status_code == 503
