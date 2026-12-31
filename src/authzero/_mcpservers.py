from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Literal, Protocol, TypedDict, cast
from urllib.parse import quote

from ._errors import Problem

McpToolSource = dict[str, Any]


class McpPlanUse(TypedDict):
    route: str
    operations: list[str]


class McpServerPlan(McpPlanUse):
    closed: list[str]


class McpServerRoute(TypedDict):
    route: str
    permissions: list[str]


class _McpWarning(TypedDict, total=False):
    tools: list[str]


class McpWarning(_McpWarning):
    code: Literal["many_tools", "similar_tools"]


class _McpTool(TypedDict, total=False):
    published_version: int


class McpTool(_McpTool):
    name: str
    title: str
    says: str
    route: str
    state: Literal["draft", "open", "not_given"]
    changes: bool
    scopes: list[str]
    latest_version: int
    created_at: str


class McpServer(TypedDict):
    key: str
    name: str
    instructions: str
    paused: bool
    url: str
    domain: str
    routes: list[McpServerRoute]
    tools: list[McpTool]
    plans: list[McpServerPlan]
    warnings: list[McpWarning]
    created_at: str


class McpToolProblem(TypedDict):
    at: str
    message: str


class _McpToolCheck(TypedDict, total=False):
    definition: dict[str, Any]


class McpToolCheck(_McpToolCheck):
    problems: list[McpToolProblem]
    weak: list[McpToolProblem]


class _ApiOperation(TypedDict, total=False):
    says: str
    tool: str
    reason: str


class ApiOperation(_ApiOperation):
    operation: str
    method: str
    path: str


class UnfitTool(TypedDict):
    mcp_server: str
    tool: str
    version: int
    problems: list[McpToolProblem]


class ApiDescription(TypedDict):
    title: str
    version: str
    server: str
    operations: list[ApiOperation]
    unnamed: int
    unfit: list[UnfitTool]
    created_at: str


class McpPlan(TypedDict):
    id: str
    route: str
    source: dict[str, Any]
    uses: int
    first_used_at: str
    last_used_at: str


class Caller(Protocol):
    def call(self, method: str, path: str, body: object = None) -> Any: ...


def _path(*parts: str) -> str:
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("a name in a path cannot be empty or only dots")
    return "".join(f"/{quote(part, safe='')}" for part in parts)


def _given(**values: object) -> dict[str, object]:
    return {name: value for name, value in values.items() if value is not None}


class McpServers:
    def __init__(self, management: Caller, application: str) -> None:
        self._management = management
        self._base = f"{_path('applications', application)}/relay"

    def _call(self, method: str, *parts: str, body: object = None) -> Any:
        return self._management.call(method, self._base + _path(*parts), body)

    def list(self) -> Sequence[McpServer]:
        return cast("Sequence[McpServer]", self._call("GET", "mcp-servers")["mcp_servers"])

    def get(self, key: str) -> McpServer:
        return cast(McpServer, self._call("GET", "mcp-servers", key))

    def create(
        self,
        key: str,
        *,
        name: str | None = None,
        instructions: str | None = None,
        domain: str | None = None,
        plans: Sequence[McpPlanUse] | None = None,
    ) -> McpServer:
        body = _given(key=key, name=name, instructions=instructions, domain=domain, plans=plans)
        return cast(McpServer, self._call("POST", "mcp-servers", body=body))

    def change(
        self,
        key: str,
        *,
        name: str | None = None,
        instructions: str | None = None,
        paused: bool | None = None,
        domain: str | None = None,
        plans: Sequence[McpPlanUse] | None = None,
    ) -> McpServer:
        body = _given(name=name, instructions=instructions, paused=paused, domain=domain, plans=plans)
        return cast(McpServer, self._call("PATCH", "mcp-servers", key, body=body))

    def delete(self, key: str) -> None:
        self._call("DELETE", "mcp-servers", key)

    def describe_api(self, route: str, open_api: str) -> ApiDescription:
        return cast(ApiDescription, self._call("PUT", "routes", route, "api-description", body={"document": open_api}))

    def allow(self, key: str, route: str, permissions: Sequence[str]) -> None:
        if isinstance(permissions, str):
            raise TypeError("permissions has to be a list")
        self._call("PUT", "routes", route, "mcp-servers", key, body={"permissions": permissions})

    def disallow(self, key: str, route: str) -> None:
        self._call("DELETE", "routes", route, "mcp-servers", key)

    def draft(self, route: str, operation: str) -> McpToolSource:
        return cast(McpToolSource, self._call("GET", "routes", route, "api-description", "operations", operation)["source"])

    def check(self, route: str, source: Mapping[str, Any]) -> McpToolCheck:
        return cast(McpToolCheck, self._call("POST", "routes", route, "api-description", "check", body={"source": source}))

    def publish(self, key: str, route: str, source: Mapping[str, Any]) -> McpTool:
        name = source.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("a tool is an object with a name")
        tool = ("mcp-servers", key, "tools", name)
        body = {"route": route, "source": source}
        try:
            version = self._call("POST", *tool, "versions", body=body)["version"]
        except Problem as e:
            if e.code != "mcp_tool_not_found":
                raise
            self._call("POST", "mcp-servers", key, "tools", body=body)
            version = 1
        return cast(McpTool, self._call("PUT", *tool, "publication", body={"version": version}))

    def version(self, key: str, tool: str, version: int) -> McpToolSource:
        return cast(McpToolSource, self._call("GET", "mcp-servers", key, "tools", tool, "versions", str(version))["source"])

    def unpublish(self, key: str, tool: str) -> None:
        self._call("DELETE", "mcp-servers", key, "tools", tool, "publication")

    def delete_tool(self, key: str, tool: str) -> None:
        self._call("DELETE", "mcp-servers", key, "tools", tool)

    def plans(self, key: str) -> Sequence[McpPlan]:
        return cast("Sequence[McpPlan]", self._call("GET", "mcp-servers", key, "plans")["plans"])

    def forget_plan(self, key: str, plan: str) -> None:
        self._call("DELETE", "mcp-servers", key, "plans", plan)
