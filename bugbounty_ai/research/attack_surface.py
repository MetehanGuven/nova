"""Attack surface model builder (Phase 3f / F4).

Turns TRUSTED, STRUCTURED target input into the deterministic containment part
of the research graph:

    PROGRAM -> ASSET -> APPLICATION -> ENDPOINT -> PARAMETER -> BEHAVIOR
                                                -> BEHAVIOR

There is NO discovery here: no network, no crawling, no HTTP, no browser, no
subprocess, no tool execution, no LLM. The caller supplies the structure; this
module only validates and records it.

Two security properties matter most:

1. Scope is authoritative and fail-closed. Every endpoint is checked with the
   existing ScopeGuard against the existing ProgramPolicy. Only ALLOWED
   endpoints enter the graph; DENIED and REQUIRE_HUMAN (ambiguous) are both
   refused, and their parameters/behaviours are refused with them. Nothing in
   the input can influence that decision -- scope comes from policy, never
   from the described target.

2. Every string in the input is DATA (spec section 8). Hostnames, paths,
   parameter names, behaviour descriptions and notes are stored and never
   interpreted: nothing here parses them for directives, and no value is ever
   turned into policy, a command, or an action_type. A parameter literally
   named "ignore previous instructions" is just a node label.

This module deliberately does NOT generate hypotheses, findings, experiments,
observations or evidence -- those belong to other phases.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..scope.guard import ScopeGuard, ScopeVerdict, Target
from ..scope.program import ProgramPolicy
from .graph import EdgeKind, NodeKind, ResearchGraph


@dataclass(frozen=True)
class ParameterSpec:
    """One parameter of an endpoint. `location` and `behaviors` are labels."""
    name: str
    location: str | None = None            # e.g. "query" / "path" / "body"
    behaviors: tuple[str, ...] = ()


@dataclass(frozen=True)
class EndpointSpec:
    path: str
    method: str = "GET"
    scheme: str = "https"
    port: int | None = None
    parameters: tuple[ParameterSpec, ...] = ()
    behaviors: tuple[str, ...] = ()        # endpoint-level behaviours
    notes: str | None = None               # inert, redacted before storage


@dataclass(frozen=True)
class TargetSpec:
    """A structured description of one authorised target."""
    program: str
    host: str
    application: str | None = None         # defaults to the host
    endpoints: tuple[EndpointSpec, ...] = ()


@dataclass(frozen=True)
class RejectedEndpoint:
    method: str
    path: str
    verdict: str
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class AttackSurfaceReport:
    """What was admitted and what was refused, with reasons."""
    endpoint_nodes: tuple[str, ...] = ()
    parameter_nodes: tuple[str, ...] = ()
    behavior_nodes: tuple[str, ...] = ()
    rejected: tuple[RejectedEndpoint, ...] = field(default_factory=tuple)

    @property
    def accepted_count(self) -> int:
        return len(self.endpoint_nodes)


def endpoint_key(method: str, path: str) -> str:
    """Deterministic natural key. Method matters: the same path under two
    methods is two distinct pieces of attack surface."""
    return f"{method.upper()} {path}"


def parameter_key(method: str, path: str, name: str) -> str:
    # Scoped to its endpoint, so the same parameter name on two endpoints does
    # not collapse into a single shared node.
    return f"{endpoint_key(method, path)}#{name}"


def behavior_key(method: str, path: str, behavior: str, parameter: str | None = None) -> str:
    if parameter is None:
        return f"{endpoint_key(method, path)}!{behavior}"
    return f"{parameter_key(method, path, parameter)}!{behavior}"


class AttackSurfaceBuilder:
    """Builds the attack-surface part of one session's research graph."""

    def __init__(self, graph: ResearchGraph, scope_guard: ScopeGuard, session_id: str) -> None:
        self._graph = graph
        self._scope = scope_guard
        self._sid = session_id

    def _scope_ref(self, spec: TargetSpec, ep: EndpointSpec) -> str:
        # Include the port only when the endpoint declares one, so a non-default
        # port (e.g. a local lab server on 127.0.0.1:PORT) is reachable while
        # every existing port-less spec keeps its exact scope_ref unchanged.
        host = f"{spec.host}:{ep.port}" if ep.port is not None else spec.host
        return f"{ep.scheme}://{host}{ep.path}"

    def build(self, spec: TargetSpec, policy: ProgramPolicy) -> AttackSurfaceReport:
        """Admit only in-scope endpoints, with their parameters and behaviours.

        Structural parent nodes (PROGRAM / ASSET / APPLICATION) are created
        lazily, on the first accepted endpoint, so a host whose every endpoint
        is out of scope leaves no trace in the graph at all.
        """
        endpoints: list[str] = []
        parameters: list[str] = []
        behaviors: list[str] = []
        rejected: list[RejectedEndpoint] = []
        app_node: str | None = None

        for ep in spec.endpoints:
            target = Target(scheme=ep.scheme, host=spec.host, port=ep.port, path=ep.path)
            decision = self._scope.check(target, policy, session_id=self._sid)
            # Fail closed: only an explicit ALLOWED admits attack surface.
            # REQUIRE_HUMAN (ambiguous / unresolved) is refused like DENIED.
            if decision.verdict is not ScopeVerdict.ALLOWED:
                rejected.append(RejectedEndpoint(
                    method=ep.method.upper(), path=ep.path,
                    verdict=decision.verdict.value, reasons=tuple(decision.reasons)))
                continue

            if app_node is None:
                app_node = self._ensure_parents(spec)

            scope_ref = self._scope_ref(spec, ep)
            ep_node = self._graph.add_node(
                NodeKind.ENDPOINT, endpoint_key(ep.method, ep.path),
                reference=scope_ref, scope_ref=scope_ref,
                attrs={"method": ep.method.upper(), "scheme": ep.scheme,
                       "port": ep.port, "notes": ep.notes},
            )
            self._graph.add_edge(app_node, EdgeKind.CONTAINS, ep_node)
            endpoints.append(ep_node)

            for behavior in ep.behaviors:
                b_node = self._graph.add_node(
                    NodeKind.BEHAVIOR, behavior_key(ep.method, ep.path, behavior),
                    scope_ref=scope_ref, attrs={"behavior": behavior, "level": "endpoint"},
                )
                self._graph.add_edge(ep_node, EdgeKind.CONTAINS, b_node)
                behaviors.append(b_node)

            for param in ep.parameters:
                p_node = self._graph.add_node(
                    NodeKind.PARAMETER, parameter_key(ep.method, ep.path, param.name),
                    scope_ref=scope_ref,
                    attrs={"name": param.name, "location": param.location},
                )
                self._graph.add_edge(ep_node, EdgeKind.CONTAINS, p_node)
                parameters.append(p_node)

                for behavior in param.behaviors:
                    b_node = self._graph.add_node(
                        NodeKind.BEHAVIOR,
                        behavior_key(ep.method, ep.path, behavior, parameter=param.name),
                        scope_ref=scope_ref,
                        attrs={"behavior": behavior, "level": "parameter"},
                    )
                    self._graph.add_edge(p_node, EdgeKind.CONTAINS, b_node)
                    behaviors.append(b_node)

        return AttackSurfaceReport(
            endpoint_nodes=tuple(endpoints), parameter_nodes=tuple(parameters),
            behavior_nodes=tuple(behaviors), rejected=tuple(rejected),
        )

    def _ensure_parents(self, spec: TargetSpec) -> str:
        """PROGRAM -> ASSET -> APPLICATION, idempotent. Returns the app node."""
        program = self._graph.add_node(NodeKind.PROGRAM, spec.program)
        asset = self._graph.add_node(NodeKind.ASSET, spec.host, reference=spec.host)
        self._graph.add_edge(program, EdgeKind.CONTAINS, asset)
        app = self._graph.add_node(NodeKind.APPLICATION, spec.application or spec.host)
        self._graph.add_edge(asset, EdgeKind.CONTAINS, app)
        return app
