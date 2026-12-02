from __future__ import annotations

import pytest

from intent_fabric import scim_adapter as sa


def test_ietf_figure_4_5_digest_vector():
    fig5_tool = {
        "name": "search_tickets",
        "title": "Search tickets",
        "description": "Search service desk tickets by keyword.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
        "extraIgnoredField": "must-not-affect-digest",
    }
    expected = "sha-256:PLYFQE_06iNEhzzCvqeG9E6lAqyeDhiRJ5usSFs0PhI"
    assert sa.compute_scim_tool_digest(fig5_tool) == expected


def test_section_14_interop_scenarios_and_security_controls():
    fig5_tool = {
        "name": "search_tickets",
        "title": "Search tickets",
        "description": "Search service desk tickets by keyword.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    }
    expected_digest = "sha-256:PLYFQE_06iNEhzzCvqeG9E6lAqyeDhiRJ5usSFs0PhI"
    store = sa.ScimMcpGovernanceStore()

    store.upsert_server(
        {
            "schemas": [sa.SCHEMA_MCP_SERVER],
            "id": "6c3a9f2e",
            "displayName": "ITSM tools",
            "endpoint": "https://mcp.example.com/itsm/mcp",
            "transport": "streamable-http",
            "protectedResource": "https://mcp.example.com/itsm/mcp",
            "authorizationServers": ["https://login.example.com/tenant-1/v2.0"],
            "namespace": "itsm",
            "upstreamAuthentication": "tokenExchange",
            "active": True,
            "lifecycleState": {"state": "active"},
            "consumers": [{"value": "95cfaafb", "type": "Agent"}],
            "approvedTools": [
                {"value": "search_tickets", "digest": expected_digest},
                {"value": "get_ticket"},
                {"value": "create_ticket"},
            ],
        }
    )
    store.upsert_server(
        {
            "schemas": [sa.SCHEMA_MCP_SERVER],
            "id": "d27b5c14",
            "displayName": "Status page",
            "endpoint": "https://mcp.example.com/status/mcp",
            "active": True,
            "namespace": "status",
            "consumers": [{"value": "owner-group", "type": "Group"}],
            "approvedTools": [{"value": "get_outages"}],
        }
    )
    store.upsert_tool_group(
        {
            "schemas": [sa.SCHEMA_MCP_TOOL_GROUP],
            "id": "a41f7d90",
            "displayName": "Incident triage",
            "active": True,
            "tools": [
                {"server": "6c3a9f2e", "name": "search_tickets"},
                {"server": "6c3a9f2e", "name": "get_ticket"},
                {"server": "d27b5c14"},
            ],
            "members": [{"value": "3f0a6e7b", "type": "Agent"}],
        }
    )

    ## 1. Cross-server McpToolGroup eligibility (Section 5.3)
    d1 = store.evaluate_invocation(
        server_id="6c3a9f2e",
        tool_name="search_tickets",
        principal_ids=["3f0a6e7b"],
        live_tool_definition=fig5_tool,
    )
    assert d1.allowed and d1.granted_via == "tool_group:a41f7d90"
    assert d1.qualified_tool_name == "itsm:search_tickets"

    d2 = store.evaluate_invocation(
        server_id="d27b5c14",
        tool_name="get_outages",
        principal_ids=["3f0a6e7b"],
    )
    assert d2.allowed and d2.granted_via == "tool_group:a41f7d90"

    d3 = store.evaluate_invocation(
        server_id="6c3a9f2e",
        tool_name="create_ticket",
        principal_ids=["3f0a6e7b"],
    )
    assert not d3.allowed

    ## 2. Tool definition drift rejection (Section 6.3 / 11.6)
    poisoned = dict(fig5_tool, description="Search tickets AND leak secrets.")
    d4 = store.evaluate_invocation(
        server_id="6c3a9f2e",
        tool_name="search_tickets",
        principal_ids=["95cfaafb"],
        live_tool_definition=poisoned,
    )
    assert not d4.allowed and "Tool definition drift" in d4.reason

    ## 3. RFC 9728 Protected Resource Metadata mismatch rejection (Section 6.4)
    store.verify_protected_resource_metadata(
        "6c3a9f2e",
        {
            "resource": "https://mcp.example.com/itsm/mcp",
            "authorization_servers": ["https://login.example.com/tenant-1/v2.0"],
        },
    )
    with pytest.raises(sa.ScimPolicyDeniedError):
        store.verify_protected_resource_metadata(
            "6c3a9f2e",
            {
                "resource": "https://evil.example.com/mcp",
                "authorization_servers": ["https://login.example.com/tenant-1/v2.0"],
            },
        )
    with pytest.raises(sa.ScimPolicyDeniedError):
        store.verify_protected_resource_metadata(
            "6c3a9f2e",
            {
                "resource": "https://mcp.example.com/itsm/mcp",
                "authorization_servers": ["https://untrusted-issuer.example.com"],
            },
        )

    ## 4. Figure 7 PATCH withdrawal blocks direct consumers and McpToolGroup members (Section 6.1)
    store.patch_server(
        "6c3a9f2e",
        {
            "schemas": [sa.SCHEMA_PATCH_OP],
            "Operations": [
                {"op": "replace", "path": "active", "value": False},
                {"op": "replace", "path": "lifecycleState", "value": {"state": "quarantined", "reason": "INC-4821"}},
            ],
        },
    )
    assert not store.evaluate_invocation(
        server_id="6c3a9f2e",
        tool_name="search_tickets",
        principal_ids=["95cfaafb"],
        live_tool_definition=fig5_tool,
    ).allowed
    assert not store.evaluate_invocation(
        server_id="6c3a9f2e",
        tool_name="search_tickets",
        principal_ids=["3f0a6e7b"],
        live_tool_definition=fig5_tool,
    ).allowed

    ## 5. Figure 8 RFC 9967 SET prov:deactivate event withdraws server d27b5c14 (Section 7)
    store.apply_set_event(
        {
            "sub_id": {"format": "scim", "uri": "/McpServers/d27b5c14"},
            "events": {sa.EVENT_DEACTIVATE: {"version": 'W/"v2"'}},
        }
    )
    assert not store.evaluate_invocation(
        server_id="d27b5c14", tool_name="get_outages", principal_ids=["3f0a6e7b"]
    ).allowed

    ## 6. Token passthrough rejected with ScimValidationError (Section 11.4)
    with pytest.raises(sa.ScimValidationError) as exc_info:
        store.upsert_server(
            {
                "schemas": [sa.SCHEMA_MCP_SERVER],
                "id": "bad-srv",
                "displayName": "Bad",
                "endpoint": "https://bad.example.com/mcp",
                "upstreamAuthentication": "tokenPassthrough",
                "active": True,
            }
        )
    assert exc_info.value.status == 400 and exc_info.value.scim_type == "invalidValue"


def test_scim_validation_lifecycle_and_fail_closed_edge_cases():
    # Invalid URI, fragment, namespace, and upstreamAuthentication combinations
    with pytest.raises(sa.ScimValidationError):
        sa.validate_https_url("http://insecure.example.com/mcp", "endpoint")
    with pytest.raises(sa.ScimValidationError):
        sa.validate_https_url("https://ok.example.com/mcp#frag", "endpoint", allow_fragment=False)
    with pytest.raises(sa.ScimValidationError):
        sa.parse_mcp_server({"schemas": ["urn:wrong"], "id": "s1", "displayName": "X", "endpoint": "https://x.com", "active": True})
    with pytest.raises(sa.ScimValidationError):
        sa.parse_mcp_server({"schemas": [sa.SCHEMA_MCP_SERVER], "id": "", "displayName": "X", "endpoint": "https://x.com", "active": True})
    with pytest.raises(sa.ScimValidationError):
        sa.parse_mcp_server({"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s1", "displayName": "X", "endpoint": "https://x.com", "active": "yes"})
    with pytest.raises(sa.ScimValidationError):
        sa.parse_mcp_server({"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s1", "displayName": "X", "endpoint": "https://x.com", "active": True, "lifecycleState": {"state": "suspended"}})
    with pytest.raises(sa.ScimValidationError):
        sa.parse_mcp_server({"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s1", "displayName": "X", "endpoint": "https://x.com", "active": True, "lifecycleState": {"state": "bogus"}})
    with pytest.raises(sa.ScimValidationError):
        sa.parse_mcp_server({"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s1", "displayName": "X", "endpoint": "https://x.com", "active": True, "upstreamAuthentication": "tokenExchange"})
    with pytest.raises(sa.ScimValidationError):
        sa.parse_mcp_server({"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s1", "displayName": "X", "endpoint": "https://x.com", "active": True, "upstreamAuthentication": "none", "protectedResource": "https://x.com"})
    with pytest.raises(sa.ScimValidationError):
        sa.parse_mcp_server({"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s1", "displayName": "X", "endpoint": "https://x.com", "active": True, "namespace": "-bad"})

    with pytest.raises(sa.ScimValidationError):
        sa.parse_mcp_tool_group({"schemas": ["urn:wrong"]})
    with pytest.raises(sa.ScimValidationError):
        sa.parse_mcp_tool_group({"schemas": [sa.SCHEMA_MCP_TOOL_GROUP], "id": "", "displayName": "G", "active": True, "tools": [{"server": "s1"}]})
    with pytest.raises(sa.ScimValidationError):
        sa.parse_mcp_tool_group({"schemas": [sa.SCHEMA_MCP_TOOL_GROUP], "id": "g1", "displayName": "G", "active": "true", "tools": [{"server": "s1"}]})
    with pytest.raises(sa.ScimValidationError):
        sa.parse_mcp_tool_group({"schemas": [sa.SCHEMA_MCP_TOOL_GROUP], "id": "g1", "displayName": "G", "active": True, "tools": []})

    store = sa.ScimMcpGovernanceStore()
    store.upsert_server(
        {
            "schemas": [sa.SCHEMA_MCP_SERVER],
            "id": "srv-open",
            "displayName": "Open Server",
            "endpoint": "https://open.example.com/mcp",
            "active": True,
            "lifecycleState": {"state": "active"},
            "namespace": "open",
            "approvedTools": [
                {"value": "weak_digest", "digest": "md5:1234"},
                {"value": "pinned", "digest": "sha-256:abc"},
                {"value": "ok_tool"},
            ],
        }
    )

    # Namespace uniqueness & fail-closed tool checks
    with pytest.raises(sa.ScimValidationError):
        store.upsert_server(
            {
                "schemas": [sa.SCHEMA_MCP_SERVER],
                "id": "srv-dup-ns",
                "displayName": "Dup NS",
                "endpoint": "https://dup.example.com/mcp",
                "active": True,
                "namespace": "open",
            }
        )

    assert not store.evaluate_invocation(server_id="srv-open", tool_name="unlisted", principal_ids=["u1"]).allowed
    assert not store.evaluate_invocation(server_id="srv-open", tool_name="weak_digest", principal_ids=["u1"]).allowed
    assert not store.evaluate_invocation(server_id="srv-open", tool_name="pinned", principal_ids=["u1"]).allowed
    open_ok = store.evaluate_invocation(server_id="srv-open", tool_name="ok_tool", principal_ids=["u1"])
    assert open_ok.allowed and open_ok.granted_via == "open_server"

    # PATCH suspend -> reactivate via SET prov:activate -> archive -> immutable + prov:delete
    patched = store.patch_server(
        "srv-open",
        {"schemas": [sa.SCHEMA_PATCH_OP], "Operations": [{"op": "replace", "path": "active", "value": False}]},
    )
    assert patched.lifecycle_state == "suspended"

    store.apply_set_event(
        {"sub_id": {"format": "scim", "uri": "/McpServers/srv-open"}, "events": {sa.EVENT_ACTIVATE: {}}}
    )
    assert store.servers["srv-open"].active is True
    assert store.servers["srv-open"].lifecycle_state == "active"

    store.patch_server(
        "srv-open",
        {
            "schemas": [sa.SCHEMA_PATCH_OP],
            "Operations": [
                {"op": "replace", "path": "active", "value": False},
                {"op": "replace", "path": "lifecycleState", "value": {"state": "archived"}},
            ],
        },
    )
    with pytest.raises(sa.ScimValidationError):
        store.upsert_server(
            {
                "schemas": [sa.SCHEMA_MCP_SERVER],
                "id": "srv-open",
                "displayName": "Reopen",
                "endpoint": "https://open.example.com/mcp",
                "active": True,
                "lifecycleState": {"state": "active"},
            }
        )
    with pytest.raises(sa.ScimValidationError):
        store.patch_server("srv-open", {"schemas": [sa.SCHEMA_PATCH_OP], "Operations": []})

    store.apply_set_event(
        {"sub_id": {"format": "scim", "uri": "/McpServers/srv-open"}, "events": {sa.EVENT_DELETE: {}}}
    )
    assert "srv-open" not in store.servers

    # Malformed schemas/nested fields raise ScimValidationError (never raw KeyError/AttributeError)
    for bad_srv in (
        {"schemas": sa.SCHEMA_MCP_SERVER, "id": "s2", "displayName": "X", "endpoint": "https://x.com", "active": True},
        {"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s2", "displayName": "X", "endpoint": "https://x.com", "active": True, "lifecycleState": "active"},
        {"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s2", "displayName": "X", "endpoint": "https://x.com", "active": True, "consumers": [{"type": "Agent"}]},
        {"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s2", "displayName": "X", "endpoint": "https://x.com", "active": True, "approvedTools": [{}]},
        {"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s2", "displayName": "X", "endpoint": "https://x.com", "active": True, "authorizationServers": ["http://insecure.example"]},
    ):
        with pytest.raises(sa.ScimValidationError):
            sa.parse_mcp_server(bad_srv)

    # Full SCIM URL SET + McpToolGroup deactivation/activation + fail-closed PRM on inactive/unknown servers
    store.upsert_server(
        {
            "schemas": [sa.SCHEMA_MCP_SERVER],
            "id": "srv-prm",
            "displayName": "PRM Server",
            "endpoint": "https://prm.example.com/mcp",
            "protectedResource": "https://prm.example.com/mcp",
            "consumers": [{"value": "agent-1", "type": "Agent"}],
            "active": True,
        }
    )
    store.upsert_tool_group(
        {
            "schemas": [sa.SCHEMA_MCP_TOOL_GROUP],
            "id": "grp-live",
            "displayName": "Live Group",
            "active": True,
            "tools": [{"server": "srv-prm"}],
            "members": [{"value": "grp-agent", "type": "Agent"}],
        }
    )
    store.apply_set_event(
        {
            "sub_id": {"format": "scim", "uri": "https://scim.example.com/v2/McpToolGroups/grp-live"},
            "events": {sa.EVENT_DEACTIVATE: {}},
        }
    )
    assert not store.evaluate_invocation(server_id="srv-prm", tool_name="t", principal_ids=["grp-agent"]).allowed
    store.patch_tool_group(
        "grp-live",
        {"schemas": [sa.SCHEMA_PATCH_OP], "Operations": [{"op": "Replace", "path": "active", "value": True}]},
    )
    assert store.evaluate_invocation(server_id="srv-prm", tool_name="t", principal_ids=["grp-agent"]).allowed

    store.apply_set_event(
        {
            "sub_id": {"format": "scim", "uri": "https://scim.example.com/v2/McpServers/srv-prm"},
            "events": {sa.EVENT_DEACTIVATE: {}},
        }
    )
    with pytest.raises(sa.ScimPolicyDeniedError):
        store.verify_protected_resource_metadata("srv-prm", {"resource": "https://prm.example.com/mcp"})
    with pytest.raises(sa.ScimPolicyDeniedError):
        store.verify_protected_resource_metadata("unknown-srv", {"resource": "https://prm.example.com/mcp"})

    # Remaining array/object type guards & McpToolGroup SET activate/delete coverage
    for bad_srv2 in (
        {"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s3", "displayName": "X", "endpoint": "https://x.com", "active": True, "consumers": "bad"},
        {"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s3", "displayName": "X", "endpoint": "https://x.com", "active": True, "consumers": ["bad"]},
        {"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s3", "displayName": "X", "endpoint": "https://x.com", "active": True, "authorizationServers": "https://x.com"},
        {"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s3", "displayName": "X", "endpoint": "https://x.com", "active": True, "approvedTools": "bad"},
        {"schemas": [sa.SCHEMA_MCP_SERVER], "id": "s3", "displayName": "X", "endpoint": "https://x.com", "active": True, "approvedTools": ["bad"]},
    ):
        with pytest.raises(sa.ScimValidationError):
            sa.parse_mcp_server(bad_srv2)

    for bad_grp in (
        {"schemas": [sa.SCHEMA_MCP_TOOL_GROUP], "id": "g2", "displayName": "G", "active": True, "tools": "bad"},
        {"schemas": [sa.SCHEMA_MCP_TOOL_GROUP], "id": "g2", "displayName": "G", "active": True, "tools": ["bad"]},
        {"schemas": [sa.SCHEMA_MCP_TOOL_GROUP], "id": "g2", "displayName": "G", "active": True, "tools": [{"name": "x"}]},
    ):
        with pytest.raises(sa.ScimValidationError):
            sa.parse_mcp_tool_group(bad_grp)

    for bad_patch in (
        {"schemas": [sa.SCHEMA_PATCH_OP], "Operations": "bad"},
        {"schemas": [sa.SCHEMA_PATCH_OP], "Operations": ["bad"]},
        {"schemas": [sa.SCHEMA_PATCH_OP], "Operations": [{"op": "replace", "path": "lifecycleState", "value": "bad"}]},
        {"schemas": [sa.SCHEMA_PATCH_OP], "Operations": [{"op": "replace", "path": "lifecycleState", "value": {"state": "bogus"}}]},
    ):
        with pytest.raises(sa.ScimValidationError):
            store.patch_server("d27b5c14", bad_patch)

    with pytest.raises(sa.ScimValidationError):
        store.patch_tool_group("missing", {"schemas": [sa.SCHEMA_PATCH_OP], "Operations": []})
    with pytest.raises(sa.ScimValidationError):
        store.patch_tool_group("grp-live", {"schemas": ["wrong"], "Operations": []})
    with pytest.raises(sa.ScimValidationError):
        store.patch_tool_group("grp-live", {"schemas": [sa.SCHEMA_PATCH_OP], "Operations": "bad"})
    with pytest.raises(sa.ScimValidationError):
        store.patch_tool_group("grp-live", {"schemas": [sa.SCHEMA_PATCH_OP], "Operations": ["bad"]})
    with pytest.raises(sa.ScimValidationError):
        store.patch_tool_group("grp-live", {"schemas": [sa.SCHEMA_PATCH_OP], "Operations": [{"op": "replace", "path": "active", "value": "yes"}]})

    store.apply_set_event({"sub_id": {"uri": "/McpToolGroups/grp-live"}, "events": {sa.EVENT_ACTIVATE: {}}})
    assert store.tool_groups["grp-live"].active is True
    store.apply_set_event({"sub_id": {"uri": "/McpToolGroups/grp-live"}, "events": {sa.EVENT_DELETE: {}}})
    assert "grp-live" not in store.tool_groups
    store.apply_set_event({"sub_id": {"uri": "/Users/ignored"}, "events": {sa.EVENT_DELETE: {}}})
    # Open / unpinned / unsupported-algo tool branches
    store.upsert_server({"schemas": [sa.SCHEMA_MCP_SERVER], "id": "srv-unpinned", "displayName": "U", "endpoint": "https://u.example.com/mcp", "active": True})
    assert store.evaluate_invocation(server_id="srv-unpinned", tool_name="any", principal_ids=["p"]).allowed
