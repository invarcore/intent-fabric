# Copyright 2026 Invarcore Organization
# SPDX-License-Identifier: Apache-2.0

"""SCIM 2.0 McpServer & McpToolGroup Governance Adapter (draft-gaikwad-scim-mcp-server-00).

Implements schema validation, RFC 8785 JCS tool definition digest verification,
RFC 7644 PatchOp lifecycle withdrawal/updates, RFC 9728 Protected Resource Metadata
verification, and RFC 9967 SCIM Security Event Token (SET) handling.

Per Section 11.2, SCIM McpServer and McpToolGroup records govern *eligibility*
and *approved tool digests* only — never OAuth authorization. Individual tool
invocations remain subject to the MCP server's own authorization server.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import hashlib
import re
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

from intent_fabric.override_delta import rfc8785_canonical_bytes

SCHEMA_MCP_SERVER = "urn:ietf:params:scim:schemas:core:2.0:McpServer"
SCHEMA_MCP_TOOL_GROUP = "urn:ietf:params:scim:schemas:core:2.0:McpToolGroup"
SCHEMA_PATCH_OP = "urn:ietf:params:scim:api:messages:2.0:PatchOp"

EVENT_DEACTIVATE = "urn:ietf:params:scim:event:prov:deactivate"
EVENT_DELETE = "urn:ietf:params:scim:event:prov:delete"
EVENT_ACTIVATE = "urn:ietf:params:scim:event:prov:activate"

VALID_LIFECYCLE_STATES = frozenset({"established", "active", "suspended", "quarantined", "archived"})
VALID_UPSTREAM_AUTH = frozenset({"tokenExchange", "credentialInjection", "none"})
DIGEST_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")
NAMESPACE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,30}[A-Za-z0-9])?$")


class ScimValidationError(ValueError):
    """Maps to HTTP 400 with SCIM error type invalidValue (RFC 7644 Section 3.12)."""

    status: int = 400
    scim_type: str = "invalidValue"


class ScimPolicyDeniedError(PermissionError):
    """Raised when an MCP invocation fails SCIM McpServer or McpToolGroup governance checks."""


canonical_jcs_bytes = rfc8785_canonical_bytes


def compute_scim_tool_digest(tool_definition: Mapping[str, Any]) -> str:
    """Compute Section 4.3 (approvedTools.digest) JCS SHA-256 digest without '=' padding.

    Covers only: name, title, description, inputSchema, outputSchema, annotations.
    """
    reduced = {k: tool_definition[k] for k in DIGEST_FIELDS if k in tool_definition}
    raw_hash = hashlib.sha256(canonical_jcs_bytes(reduced)).digest()
    b64url = base64.urlsafe_b64encode(raw_hash).decode("ascii").rstrip("=")
    return f"sha-256:{b64url}"


def validate_https_url(url: str, field_name: str, *, allow_fragment: bool = False) -> None:
    """Validate that a SCIM MCP attribute is an absolute HTTPS URI."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ScimValidationError(f"Attribute '{field_name}' MUST be an absolute https URI: {url!r}")
    if not allow_fragment and parsed.fragment:
        raise ScimValidationError(f"Attribute '{field_name}' MUST NOT contain a fragment: {url!r}")


@dataclass(frozen=True)
class ApprovedToolRecord:
    """Single approved tool declaration with optional pinned digest."""

    value: str
    digest: Optional[str] = None


@dataclass(frozen=True)
class PrincipalRef:
    """Reference to an eligible consumer or group member principal."""

    value: str
    principal_type: Optional[str] = None
    display_name: Optional[str] = None


@dataclass(frozen=True)
class McpServerRecord:
    """Validated SCIM 2.0 McpServer resource."""

    server_id: str
    display_name: str
    endpoint: str
    active: bool
    lifecycle_state: Optional[str] = None
    lifecycle_reason: Optional[str] = None
    transport: Optional[str] = None
    protected_resource: Optional[str] = None
    authorization_servers: Tuple[str, ...] = ()
    namespace: Optional[str] = None
    upstream_authentication: Optional[str] = None
    consumers: Tuple[PrincipalRef, ...] = ()
    approved_tools: Tuple[ApprovedToolRecord, ...] = ()


@dataclass(frozen=True)
class ToolGroupEntry:
    """Entry granting access to an entire server or a single named tool on that server."""

    server_id: str
    tool_name: Optional[str] = None


@dataclass(frozen=True)
class McpToolGroupRecord:
    """Validated SCIM 2.0 McpToolGroup resource."""

    group_id: str
    display_name: str
    active: bool
    tools: Tuple[ToolGroupEntry, ...] = ()
    members: Tuple[PrincipalRef, ...] = ()


@dataclass(frozen=True)
class EligibilityDecision:
    """Result of evaluating consumer eligibility and approved-tool digest pinning."""

    allowed: bool
    reason: str
    qualified_tool_name: str
    upstream_authentication: Optional[str]
    protected_resource: Optional[str]
    granted_via: str


def _parse_principals(items: Optional[Any], field_name: str = "principals") -> Tuple[PrincipalRef, ...]:
    if items is None:
        return ()
    if not isinstance(items, Sequence) or isinstance(items, (str, bytes)):
        raise ScimValidationError(f"Attribute '{field_name}' MUST be an array.")
    parsed: list[PrincipalRef] = []
    for entry in items:
        if not isinstance(entry, Mapping):
            raise ScimValidationError(f"Each '{field_name}' item MUST be an object.")
        val = str(entry.get("value", "")).strip()
        if not val:
            raise ScimValidationError(f"Each '{field_name}' item MUST contain non-empty 'value'.")
        parsed.append(
            PrincipalRef(
                value=val,
                principal_type=entry.get("type"),
                display_name=entry.get("displayName"),
            )
        )
    return tuple(parsed)


def _has_schema(payload: Mapping[str, Any], expected_schema: str) -> bool:
    schemas = payload.get("schemas")
    return (
        isinstance(schemas, Sequence)
        and not isinstance(schemas, (str, bytes))
        and expected_schema in schemas
    )


def parse_mcp_server(payload: Mapping[str, Any]) -> McpServerRecord:
    """Parse and strictly validate a SCIM 2.0 McpServer resource payload."""
    if not _has_schema(payload, SCHEMA_MCP_SERVER):
        raise ScimValidationError(f"Missing required schema URI '{SCHEMA_MCP_SERVER}'.")

    server_id = str(payload.get("id", "")).strip()
    display_name = str(payload.get("displayName", "")).strip()
    endpoint = str(payload.get("endpoint", "")).strip()
    if not server_id or not display_name or not endpoint:
        raise ScimValidationError("Attributes 'id', 'displayName', and 'endpoint' are REQUIRED.")

    validate_https_url(endpoint, "endpoint", allow_fragment=True)

    if "active" not in payload or not isinstance(payload["active"], bool):
        raise ScimValidationError("Attribute 'active' MUST be a boolean.")
    active = payload["active"]

    lifecycle_state: Optional[str] = None
    lifecycle_reason: Optional[str] = None
    if "lifecycleState" in payload and payload["lifecycleState"] is not None:
        lc = payload["lifecycleState"]
        if not isinstance(lc, Mapping):
            raise ScimValidationError("Attribute 'lifecycleState' MUST be an object.")
        lifecycle_state = str(lc.get("state", "")).strip()
        lifecycle_reason = lc.get("reason")
        if lifecycle_state not in VALID_LIFECYCLE_STATES:
            raise ScimValidationError(f"Invalid lifecycleState.state: {lifecycle_state!r}")
        if (lifecycle_state == "active") != active:
            raise ScimValidationError(
                f"Inconsistent active={active} and lifecycleState.state={lifecycle_state!r} (Section 4.4)."
            )

    protected_resource = payload.get("protectedResource")
    if protected_resource is not None:
        validate_https_url(str(protected_resource), "protectedResource", allow_fragment=False)

    upstream_auth = payload.get("upstreamAuthentication")
    if upstream_auth is not None:
        if upstream_auth not in VALID_UPSTREAM_AUTH:
            raise ScimValidationError(
                f"Invalid upstreamAuthentication {upstream_auth!r}; tokenPassthrough is forbidden (Section 11.4)."
            )
        if upstream_auth == "tokenExchange" and not protected_resource:
            raise ScimValidationError(
                "upstreamAuthentication='tokenExchange' requires 'protectedResource' (Section 4.2)."
            )
        if upstream_auth == "none" and protected_resource:
            raise ScimValidationError(
                "upstreamAuthentication='none' MUST NOT set 'protectedResource' (Section 4.2)."
            )

    namespace = payload.get("namespace")
    if namespace is not None and not NAMESPACE_RE.match(str(namespace)):
        raise ScimValidationError(f"Invalid namespace {namespace!r} (Section 4.2).")

    raw_auth_servers = payload.get("authorizationServers")
    if raw_auth_servers is not None and (
        not isinstance(raw_auth_servers, Sequence) or isinstance(raw_auth_servers, (str, bytes))
    ):
        raise ScimValidationError("Attribute 'authorizationServers' MUST be an array.")
    auth_servers_list: list[str] = []
    for auth_srv in (raw_auth_servers or ()):
        auth_uri = str(auth_srv).strip()
        validate_https_url(auth_uri, "authorizationServers", allow_fragment=False)
        auth_servers_list.append(auth_uri)

    raw_approved = payload.get("approvedTools")
    if raw_approved is not None and (
        not isinstance(raw_approved, Sequence) or isinstance(raw_approved, (str, bytes))
    ):
        raise ScimValidationError("Attribute 'approvedTools' MUST be an array.")
    approved_list: list[ApprovedToolRecord] = []
    for tool_item in (raw_approved or ()):
        if not isinstance(tool_item, Mapping):
            raise ScimValidationError("Each 'approvedTools' entry MUST be an object.")
        tval = str(tool_item.get("value", "")).strip()
        if not tval:
            raise ScimValidationError("Each 'approvedTools' entry MUST contain non-empty 'value'.")
        approved_list.append(ApprovedToolRecord(value=tval, digest=tool_item.get("digest")))

    consumers = _parse_principals(payload.get("consumers"), field_name="consumers")
    approved_tools = tuple(approved_list)
    auth_servers = tuple(auth_servers_list)

    return McpServerRecord(
        server_id=server_id,
        display_name=display_name,
        endpoint=endpoint,
        active=active,
        lifecycle_state=lifecycle_state,
        lifecycle_reason=lifecycle_reason,
        transport=payload.get("transport"),
        protected_resource=protected_resource,
        authorization_servers=auth_servers,
        namespace=namespace,
        upstream_authentication=upstream_auth,
        consumers=consumers,
        approved_tools=approved_tools,
    )


def parse_mcp_tool_group(payload: Mapping[str, Any]) -> McpToolGroupRecord:
    """Parse and strictly validate a SCIM 2.0 McpToolGroup resource payload."""
    if not _has_schema(payload, SCHEMA_MCP_TOOL_GROUP):
        raise ScimValidationError(f"Missing required schema URI '{SCHEMA_MCP_TOOL_GROUP}'.")

    group_id = str(payload.get("id", "")).strip()
    display_name = str(payload.get("displayName", "")).strip()
    if not group_id or not display_name:
        raise ScimValidationError("Attributes 'id' and 'displayName' are REQUIRED.")
    if "active" not in payload or not isinstance(payload["active"], bool):
        raise ScimValidationError("Attribute 'active' MUST be a boolean.")

    raw_tools = payload.get("tools")
    if not raw_tools or not isinstance(raw_tools, Sequence) or isinstance(raw_tools, (str, bytes)):
        raise ScimValidationError(
            "Attribute 'tools' is REQUIRED and non-empty on McpToolGroup (Section 5.2)."
        )

    parsed_tools: list[ToolGroupEntry] = []
    for tool_item in raw_tools:
        if not isinstance(tool_item, Mapping):
            raise ScimValidationError("Each McpToolGroup 'tools' entry MUST be an object.")
        srv_ref = str(tool_item.get("server", "")).strip()
        if not srv_ref:
            raise ScimValidationError("Each McpToolGroup 'tools' entry MUST contain 'server'.")
        parsed_tools.append(ToolGroupEntry(server_id=srv_ref, tool_name=tool_item.get("name")))

    tools = tuple(parsed_tools)
    members = _parse_principals(payload.get("members"), field_name="members")

    return McpToolGroupRecord(
        group_id=group_id,
        display_name=display_name,
        active=payload["active"],
        tools=tools,
        members=members,
    )


@dataclass
class ScimMcpGovernanceStore:
    """SCIM 2.0 governance store and consumer evaluator for invarcore/intent-fabric.

    Enforces Sections 4.4, 5.3, 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, and 7 of
    draft-gaikwad-scim-mcp-server-00.
    """

    servers: Dict[str, McpServerRecord] = field(default_factory=dict)
    tool_groups: Dict[str, McpToolGroupRecord] = field(default_factory=dict)

    def upsert_server(self, payload: Mapping[str, Any]) -> McpServerRecord:
        """Create or update a validated McpServer record enforcing archived & namespace locks."""
        record = parse_mcp_server(payload)
        existing = self.servers.get(record.server_id)
        if existing and existing.lifecycle_state == "archived" and record.lifecycle_state != "archived":
            raise ScimValidationError(
                f"Cannot transition McpServer '{record.server_id}' out of 'archived' state (Section 4.4)."
            )
        if record.namespace:
            for other_id, other in self.servers.items():
                if other_id != record.server_id and other.namespace == record.namespace:
                    raise ScimValidationError(
                        f"Namespace {record.namespace!r} is already claimed by McpServer '{other_id}' (Section 11.5)."
                    )
        self.servers[record.server_id] = record
        return record

    def patch_server(self, server_id: str, patch_payload: Mapping[str, Any]) -> McpServerRecord:
        """Apply RFC 7644 PatchOp updates to active and lifecycleState attributes."""
        if server_id not in self.servers:
            raise ScimValidationError(f"Unknown McpServer '{server_id}'.")
        if not _has_schema(patch_payload, SCHEMA_PATCH_OP):
            raise ScimValidationError(f"Missing PatchOp schema '{SCHEMA_PATCH_OP}'.")

        cur = self.servers[server_id]
        if cur.lifecycle_state == "archived":
            raise ScimValidationError(
                f"Cannot modify archived McpServer '{server_id}' (Section 4.4)."
            )

        new_active = cur.active
        new_lc_state = cur.lifecycle_state
        new_lc_reason = cur.lifecycle_reason
        explicit_lc = False

        raw_ops = patch_payload.get("Operations") or []
        if not isinstance(raw_ops, Sequence) or isinstance(raw_ops, (str, bytes)):
            raise ScimValidationError("Attribute 'Operations' MUST be an array.")
        for op in raw_ops:
            if not isinstance(op, Mapping):
                raise ScimValidationError("Each PATCH operation MUST be an object.")
            if str(op.get("op", "")).lower() != "replace":
                continue
            path = op.get("path")
            val = op.get("value")
            if path == "active":
                if not isinstance(val, bool):
                    raise ScimValidationError("PATCH 'active' value MUST be boolean.")
                new_active = val
            elif path == "lifecycleState":
                if not isinstance(val, Mapping):
                    raise ScimValidationError("PATCH 'lifecycleState' value MUST be an object.")
                explicit_lc = True
                new_lc_state = str(val.get("state", ""))
                new_lc_reason = val.get("reason")

        if not explicit_lc and cur.lifecycle_state is not None:
            if not new_active and cur.lifecycle_state == "active":
                new_lc_state = "suspended"
            elif new_active and cur.lifecycle_state != "active":
                new_lc_state = "active"

        if new_lc_state is not None:
            if new_lc_state not in VALID_LIFECYCLE_STATES:
                raise ScimValidationError(f"Invalid lifecycleState.state: {new_lc_state!r}")
            if (new_lc_state == "active") != new_active:
                raise ScimValidationError(
                    f"Inconsistent PATCH active={new_active} and lifecycleState.state={new_lc_state!r}."
                )

        updated = McpServerRecord(
            server_id=cur.server_id,
            display_name=cur.display_name,
            endpoint=cur.endpoint,
            active=new_active,
            lifecycle_state=new_lc_state,
            lifecycle_reason=new_lc_reason,
            transport=cur.transport,
            protected_resource=cur.protected_resource,
            authorization_servers=cur.authorization_servers,
            namespace=cur.namespace,
            upstream_authentication=cur.upstream_authentication,
            consumers=cur.consumers,
            approved_tools=cur.approved_tools,
        )
        self.servers[server_id] = updated
        return updated

    def patch_tool_group(
        self,
        group_id: str,
        patch_payload: Mapping[str, Any],
    ) -> McpToolGroupRecord:
        """Apply RFC 7644 PatchOp updates to McpToolGroup active status."""
        if group_id not in self.tool_groups:
            raise ScimValidationError(f"Unknown McpToolGroup '{group_id}'.")
        if not _has_schema(patch_payload, SCHEMA_PATCH_OP):
            raise ScimValidationError(f"Missing PatchOp schema '{SCHEMA_PATCH_OP}'.")
        cur = self.tool_groups[group_id]
        new_active = cur.active
        raw_ops = patch_payload.get("Operations") or []
        if not isinstance(raw_ops, Sequence) or isinstance(raw_ops, (str, bytes)):
            raise ScimValidationError("Attribute 'Operations' MUST be an array.")
        for op in raw_ops:
            if not isinstance(op, Mapping):
                raise ScimValidationError("Each PATCH operation MUST be an object.")
            if str(op.get("op", "")).lower() != "replace":
                continue
            if op.get("path") == "active":
                val = op.get("value")
                if not isinstance(val, bool):
                    raise ScimValidationError("PATCH 'active' value MUST be boolean.")
                new_active = val
        updated = McpToolGroupRecord(
            group_id=cur.group_id,
            display_name=cur.display_name,
            active=new_active,
            tools=cur.tools,
            members=cur.members,
        )
        self.tool_groups[group_id] = updated
        return updated

    def apply_set_event(self, set_payload: Mapping[str, Any]) -> None:
        """Handle RFC 9967 SCIM Security Event Tokens (Section 7)."""
        sub_uri = str((set_payload.get("sub_id") or {}).get("uri", ""))
        events = set_payload.get("events") or {}
        if "/McpServers/" in sub_uri:
            server_id = sub_uri.split("/McpServers/", 1)[1].strip("/")
            if EVENT_DELETE in events:
                self.servers.pop(server_id, None)
            elif EVENT_DEACTIVATE in events and server_id in self.servers:
                self.patch_server(
                    server_id,
                    {
                        "schemas": [SCHEMA_PATCH_OP],
                        "Operations": [{"op": "replace", "path": "active", "value": False}],
                    },
                )
            elif EVENT_ACTIVATE in events and server_id in self.servers:
                self.patch_server(
                    server_id,
                    {
                        "schemas": [SCHEMA_PATCH_OP],
                        "Operations": [{"op": "replace", "path": "active", "value": True}],
                    },
                )
        elif "/McpToolGroups/" in sub_uri:
            group_id = sub_uri.split("/McpToolGroups/", 1)[1].strip("/")
            if EVENT_DELETE in events:
                self.tool_groups.pop(group_id, None)
            elif EVENT_DEACTIVATE in events and group_id in self.tool_groups:
                self.patch_tool_group(
                    group_id,
                    {
                        "schemas": [SCHEMA_PATCH_OP],
                        "Operations": [{"op": "replace", "path": "active", "value": False}],
                    },
                )
            elif EVENT_ACTIVATE in events and group_id in self.tool_groups:
                self.patch_tool_group(
                    group_id,
                    {
                        "schemas": [SCHEMA_PATCH_OP],
                        "Operations": [{"op": "replace", "path": "active", "value": True}],
                    },
                )

    def upsert_tool_group(self, payload: Mapping[str, Any]) -> McpToolGroupRecord:
        """Create or update a validated McpToolGroup resource."""
        group = parse_mcp_tool_group(payload)
        self.tool_groups[group.group_id] = group
        return group

    def verify_protected_resource_metadata(
        self,
        server_id: str,
        prm_document: Mapping[str, Any],
    ) -> None:
        """Section 6.4: Compare RFC 9728 Protected Resource Metadata with McpServer record."""
        srv = self.servers.get(server_id)
        if srv is None or not srv.active:
            raise ScimPolicyDeniedError(
                f"McpServer '{server_id}' is inactive or unknown during RFC 9728 verification (Section 6.1/6.4)."
            )
        if not srv.protected_resource:
            return
        if prm_document.get("resource") != srv.protected_resource:
            raise ScimPolicyDeniedError(
                f"RFC 9728 metadata mismatch on '{server_id}': expected resource={srv.protected_resource!r}, "
                f"got {prm_document.get('resource')!r} (Section 6.4)."
            )
        if srv.authorization_servers:
            published_as = set(prm_document.get("authorization_servers") or [])
            if not published_as.intersection(set(srv.authorization_servers)):
                raise ScimPolicyDeniedError(
                    f"RFC 9728 authorization_servers mismatch on '{server_id}': "
                    "no approved issuer found (Section 6.4)."
                )

    def evaluate_invocation(
        self,
        *,
        server_id: str,
        tool_name: str,
        principal_ids: Sequence[str],
        live_tool_definition: Optional[Mapping[str, Any]] = None,
    ) -> EligibilityDecision:
        """Deterministic consumer eligibility and approved-tool gate (Sections 5.3, 6.1–6.3, 6.6).

        Note (Section 11.2): Eligibility is NOT OAuth authorization.
        """
        srv = self.servers.get(server_id)
        if srv is None or not srv.active:
            return EligibilityDecision(
                allowed=False,
                reason=f"McpServer '{server_id}' is inactive or deleted (Section 6.1).",
                qualified_tool_name=tool_name,
                upstream_authentication=None,
                protected_resource=None,
                granted_via="denied",
            )

        qualified = f"{srv.namespace}:{tool_name}" if srv.namespace else tool_name
        if srv.approved_tools:
            matched_tool = next((t for t in srv.approved_tools if t.value == tool_name), None)
            if matched_tool is None:
                return EligibilityDecision(
                    allowed=False,
                    reason=f"Tool '{tool_name}' is not in McpServer '{server_id}' approvedTools (Section 6.3).",
                    qualified_tool_name=qualified,
                    upstream_authentication=srv.upstream_authentication,
                    protected_resource=srv.protected_resource,
                    granted_via="denied",
                )
            if matched_tool.digest is not None:
                if not matched_tool.digest.startswith("sha-256:"):
                    return EligibilityDecision(
                        allowed=False,
                        reason=f"Unsupported digest algorithm on '{tool_name}' (Section 6.3 fail-closed).",
                        qualified_tool_name=qualified,
                        upstream_authentication=srv.upstream_authentication,
                        protected_resource=srv.protected_resource,
                        granted_via="denied",
                    )
                if live_tool_definition is None:
                    return EligibilityDecision(
                        allowed=False,
                        reason=f"Live tool definition required to verify pinned digest for '{tool_name}' (Section 6.3).",
                        qualified_tool_name=qualified,
                        upstream_authentication=srv.upstream_authentication,
                        protected_resource=srv.protected_resource,
                        granted_via="denied",
                    )
                computed = compute_scim_tool_digest(live_tool_definition)
                if computed != matched_tool.digest:
                    return EligibilityDecision(
                        allowed=False,
                        reason=(
                            f"Tool definition drift on '{tool_name}': expected {matched_tool.digest}, "
                            f"got {computed} (Section 6.3/11.6)."
                        ),
                        qualified_tool_name=qualified,
                        upstream_authentication=srv.upstream_authentication,
                        protected_resource=srv.protected_resource,
                        granted_via="denied",
                    )

        principal_set = set(principal_ids)
        if not srv.consumers:
            return EligibilityDecision(
                allowed=True,
                reason="McpServer has empty/absent consumers (open to all served principals, Section 4.3).",
                qualified_tool_name=qualified,
                upstream_authentication=srv.upstream_authentication,
                protected_resource=srv.protected_resource,
                granted_via="open_server",
            )

        server_consumer_ids = {c.value for c in srv.consumers}
        if principal_set.intersection(server_consumer_ids):
            return EligibilityDecision(
                allowed=True,
                reason="Principal directly eligible via McpServer.consumers (Section 6.2).",
                qualified_tool_name=qualified,
                upstream_authentication=srv.upstream_authentication,
                protected_resource=srv.protected_resource,
                granted_via="server_consumers",
            )

        for grp in self.tool_groups.values():
            if not grp.active:
                continue
            member_ids = {m.value for m in grp.members}
            if not principal_set.intersection(member_ids):
                continue
            for entry in grp.tools:
                if entry.server_id == server_id and (
                    entry.tool_name is None or entry.tool_name == tool_name
                ):
                    return EligibilityDecision(
                        allowed=True,
                        reason=f"Principal eligible via active McpToolGroup '{grp.group_id}' (Section 5.3).",
                        qualified_tool_name=qualified,
                        upstream_authentication=srv.upstream_authentication,
                        protected_resource=srv.protected_resource,
                        granted_via=f"tool_group:{grp.group_id}",
                    )

        return EligibilityDecision(
            allowed=False,
            reason=f"Principal {sorted(principal_set)} is not eligible for '{qualified}' on '{server_id}' (Section 6.2).",
            qualified_tool_name=qualified,
            upstream_authentication=srv.upstream_authentication,
            protected_resource=srv.protected_resource,
            granted_via="denied",
        )
