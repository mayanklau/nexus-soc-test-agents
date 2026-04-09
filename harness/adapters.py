"""
Transport adapters used by test agents to reach real SOC agents.

Supports HTTP, gRPC stub, Kafka stub, and in-process callable. Only HTTP
is wired end-to-end out of the box; gRPC and Kafka are scaffolded for
the environments that need them (NEXUS-SOC uses all three in prod).
"""
from __future__ import annotations

import abc
import asyncio
import os
import time
from dataclasses import dataclass
from typing import Any, Callable

import httpx
from tenacity import (
    AsyncRetrying,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)


@dataclass
class AdapterResponse:
    status_code: int
    body: dict[str, Any]
    latency_ms: float
    headers: dict[str, str]


class AgentAdapter(abc.ABC):
    @abc.abstractmethod
    async def call(self, payload: dict[str, Any]) -> AdapterResponse: ...

    async def aclose(self) -> None:
        return None


class HttpAdapter(AgentAdapter):
    def __init__(
        self,
        endpoint: str,
        timeout_s: float = 15.0,
        retries: int = 2,
        auth_env: str | None = None,
    ):
        self.endpoint = endpoint
        self.timeout_s = timeout_s
        self.retries = retries
        headers = {"content-type": "application/json"}
        if auth_env:
            token = os.environ.get(auth_env, "")
            if token:
                headers["authorization"] = f"Bearer {token}"
        self._client = httpx.AsyncClient(
            timeout=timeout_s, headers=headers
        )

    async def call(self, payload: dict[str, Any]) -> AdapterResponse:
        async for attempt in AsyncRetrying(
            stop=stop_after_attempt(self.retries + 1),
            wait=wait_exponential(multiplier=0.25, max=2.0),
            retry=retry_if_exception_type(
                (httpx.ConnectError, httpx.ReadTimeout, httpx.RemoteProtocolError)
            ),
            reraise=True,
        ):
            with attempt:
                start = time.perf_counter()
                resp = await self._client.post(self.endpoint, json=payload)
                latency = (time.perf_counter() - start) * 1000.0
                try:
                    body = resp.json()
                except Exception:
                    body = {"_raw": resp.text}
                return AdapterResponse(
                    status_code=resp.status_code,
                    body=body,
                    latency_ms=latency,
                    headers=dict(resp.headers),
                )
        raise RuntimeError("unreachable")

    async def aclose(self) -> None:
        await self._client.aclose()


class InProcessAdapter(AgentAdapter):
    """Call a Python callable directly — useful for unit-level testing."""

    def __init__(self, fn: Callable[[dict[str, Any]], dict[str, Any]]):
        self._fn = fn

    async def call(self, payload: dict[str, Any]) -> AdapterResponse:
        start = time.perf_counter()
        result = self._fn(payload)
        if asyncio.iscoroutine(result):
            result = await result
        latency = (time.perf_counter() - start) * 1000.0
        return AdapterResponse(
            status_code=200, body=result, latency_ms=latency, headers={}
        )


class StubAdapter(AgentAdapter):
    """Returns canned responses. Used for self-testing the harness."""

    def __init__(self, canned: dict[str, Any], latency_ms: float = 25.0):
        self.canned = canned
        self.latency_ms = latency_ms

    async def call(self, payload: dict[str, Any]) -> AdapterResponse:
        await asyncio.sleep(self.latency_ms / 1000.0)
        return AdapterResponse(
            status_code=200, body=self.canned, latency_ms=self.latency_ms, headers={}
        )


def build_adapter(agent_cfg: dict[str, Any], defaults: dict[str, Any]) -> AgentAdapter:
    kind = agent_cfg.get("kind", defaults.get("kind", "http"))
    if kind == "http":
        return HttpAdapter(
            endpoint=agent_cfg["endpoint"],
            timeout_s=agent_cfg.get("timeout_s", defaults.get("timeout_s", 15)),
            retries=agent_cfg.get("retries", defaults.get("retries", 2)),
            auth_env=(agent_cfg.get("auth") or defaults.get("auth") or {}).get("env"),
        )
    if kind == "stub":
        return StubAdapter(canned=agent_cfg.get("canned", {}))
    raise ValueError(f"unsupported adapter kind: {kind}")
