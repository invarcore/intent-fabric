"""Property-based and regression tests for Track 2 hardening in intent-fabric."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from intent_fabric.approvals.signing import (
    TokenSigner,
    canonical_approval_payload,
    canonical_approval_payload_v2,
)
from intent_fabric.contracts.batched_dag import (
    BatchedDAGToken,
    DAGPolicyViolationError,
    DAGStepSpec,
)
from intent_fabric.inter_agent_envelope import (
    InterAgentAuthError,
    InterAgentEnvelope,
    ReplayNonceLedger,
    mint_inter_agent_envelope,
    verify_inter_agent_envelope,
)
from intent_fabric.mcp.tools import IntentFabricMCPTools
from intent_fabric.models import Plan, PolicyDecisionType
from intent_fabric.override_delta import (
    OverrideLineageReceipt,
    ParameterOverrideEntry,
    _apply_rule_to_leaf,
    create_override_lineage_receipt,
    synthesize_json_schema_patch,
    verify_override_lineage_receipt,
)
from intent_fabric.policies.consumer import GovernedPolicyExecutor
from intent_fabric.policies.engine import PolicyEngine
from intent_fabric.policies.loader import PolicyRuleLoader
from intent_fabric.policies.rules import PolicyRule, RuleDecision


def test_empty_plan_requires_approval_not_allow():
    engine = PolicyEngine()
    plan = Plan(plan_id="empty_1", intent_id="i_1", summary="empty", steps=[])
    dec = engine.evaluate(plan)
    assert dec.decision == PolicyDecisionType.REQUIRES_APPROVAL
    assert dec.requires_approval is True


def test_direct_tool_dispatch_enforces_policy_and_never_swallows_typeerror():
    exec_real = GovernedPolicyExecutor(policy_engine=PolicyEngine())
    exec_real.register_tool("db_drop", lambda **kw: "dropped")
    exec_real.register_tool("analysis_review", lambda **kw: "ok")

    with pytest.raises(PermissionError):
        exec_real.execute("db_drop", {"table": "users"})

    assert exec_real.execute("analysis_review", {"scope": "logs"}) == "ok"

    class BrokenEngine:
        def evaluate(self, only_one_arg):
            return None

    exec_broken = GovernedPolicyExecutor(policy_engine=BrokenEngine())
    exec_broken.register_tool("analysis_review", lambda **kw: "ok")
    with pytest.raises(PermissionError, match="failed to evaluate"):
        exec_broken.execute("analysis_review", {"scope": "logs"})


def test_policy_loader_fails_closed_on_missing_or_corrupt_explicit_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        PolicyRuleLoader(rules_path=tmp_path / "does_not_exist.yaml")

    bad_yaml = tmp_path / "corrupt.yaml"
    bad_yaml.write_text("rules: [unclosed", encoding="utf-8")
    with pytest.raises(ValueError, match="Failed to load policy rules"):
        PolicyRuleLoader(rules_path=bad_yaml)

    wrong_shape = tmp_path / "shape.yaml"
    wrong_shape.write_text("rules: not-a-list\n", encoding="utf-8")
    with pytest.raises(ValueError, match="top-level 'rules' list"):
        PolicyRuleLoader(rules_path=wrong_shape)


def test_policy_rule_conditions_checked_when_metadata_empty_or_none():
    rule = PolicyRule(
        action_pattern="ticket_*",
        decision=RuleDecision.ALLOW,
        reason="low risk only",
        conditions={"risk": "low"},
    )
    assert rule.matches("ticket_create", None) is False
    assert rule.matches("ticket_create", {}) is False
    assert rule.matches("ticket_create", {"risk": "low"}) is True


_FIELD_STR = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",)),
    max_size=16,
)


@given(
    a1=_FIELD_STR,
    a2=_FIELD_STR,
    b1=_FIELD_STR,
    b2=_FIELD_STR,
)
@settings(max_examples=80, deadline=None)
def test_canonical_approval_payload_injective_against_delimiters(a1, a2, b1, b2):
    if (a1, a2) == (b1, b2):
        return
    p1 = canonical_approval_payload_v2(
        approval_id=a1,
        plan_id=a2,
        step_ids=["s1", "s2"],
        decision="approved",
        reviewer="r",
        timestamp="2026-12-22T00:00:00+00:00",
    )
    p2 = canonical_approval_payload_v2(
        approval_id=b1,
        plan_id=b2,
        step_ids=["s1", "s2"],
        decision="approved",
        reviewer="r",
        timestamp="2026-12-22T00:00:00+00:00",
    )
    assert p1 != p2


def test_canonical_approval_payload_v1_rejects_delimiter_injection():
    # Unified v2 length-prefixed format handles delimiters without collision or error
    p1 = canonical_approval_payload(
        approval_id="a|b",
        plan_id="c",
        step_ids=["s1"],
        decision="approved",
        reviewer="r",
        timestamp="2026-12-22T00:00:00+00:00",
    )
    p2 = canonical_approval_payload(
        approval_id="a",
        plan_id="b|c",
        step_ids=["s1"],
        decision="approved",
        reviewer="r",
        timestamp="2026-12-22T00:00:00+00:00",
    )
    assert p1 != p2

    p3 = canonical_approval_payload(
        approval_id="a",
        plan_id="b",
        step_ids=["s1,s2"],
        decision="approved",
        reviewer="r",
        timestamp="2026-12-22T00:00:00+00:00",
    )
    p4 = canonical_approval_payload(
        approval_id="a",
        plan_id="b",
        step_ids=["s1", "s2"],
        decision="approved",
        reviewer="r",
        timestamp="2026-12-22T00:00:00+00:00",
    )
    assert p3 != p4


def test_token_signer_checks_tenant_and_ttl():
    signer = TokenSigner(secret_key="test-secret-key-for-track2")
    tok = signer.sign_execution("plan_1", "digest_1", "tenant_a")
    assert signer.verify_execution(tok, expected_tenant_id="tenant_a", max_age_seconds=60.0) is True
    assert signer.verify_execution(tok, expected_tenant_id="tenant_b") is False
    future = datetime.now(UTC) + timedelta(seconds=120)
    assert signer.verify_execution(tok, max_age_seconds=60.0, now_dt=future) is False


def test_execute_batched_dag_rejects_unregistered_tools():
    secret = b"0123456789abcdef0123456789abcdef"
    tok = BatchedDAGToken.mint(
        tenant_id="t1",
        actor_id="a1",
        steps=[DAGStepSpec(step_id="s1", tool_name="unregistered_tool", arguments={})],
        secret_key=secret,
    )
    payload = {
        "token_id": tok.token_id,
        "tenant_id": tok.tenant_id,
        "actor_id": tok.actor_id,
        "issued_at": tok.issued_at,
        "expires_at": tok.expires_at,
        "ordered_steps": [
            {"step_id": s.step_id, "tool_name": s.tool_name, "arguments": s.arguments, "depends_on": list(s.depends_on)}
            for s in tok.ordered_steps
        ],
        "dag_digest": tok.dag_digest,
        "signature": tok.signature,
    }
    tools = IntentFabricMCPTools()
    with pytest.raises(DAGPolicyViolationError, match="Undeclared or forbidden tool"):
        tools.execute_batched_dag(payload, secret_key=secret, expected_tenant_id="t1", tool_handlers={})


def test_inter_agent_envelope_recomputes_canonical_bytes_and_avoids_hol_eviction():
    secret = "super-secret-agent-key-1234567890"
    env = mint_inter_agent_envelope(
        caller_agent_id="agent_a",
        target_agent_id="agent_b",
        tool_name="read_doc",
        arguments={"id": 1},
        session_nonce="n1",
        secret_key=secret,
        issued_at_epoch_s=1000.0,
        max_ttl_s=30.0,
    )
    tampered = InterAgentEnvelope(
        caller_agent_id="agent_evil",
        target_agent_id=env.target_agent_id,
        tool_name=env.tool_name,
        arguments_digest=env.arguments_digest,
        session_nonce=env.session_nonce,
        issued_at_epoch_s=env.issued_at_epoch_s,
        max_ttl_s=env.max_ttl_s,
        canonical_bytes=env.canonical_bytes,
        hmac_signature=env.hmac_signature,
    )
    ledger = ReplayNonceLedger(max_capacity=2)
    with pytest.raises(InterAgentAuthError, match="HMAC signature"):
        verify_inter_agent_envelope(
            tampered, "agent_b", "read_doc", {"id": 1}, secret, ledger, now_epoch_s=1005.0
        )

    # Head-of-line eviction test: long-TTL head entry must not block sweeping expired tail entry
    ledger.verify_and_record("long_head", now_s=100.0, ttl_s=60.0)
    ledger.verify_and_record("short_tail", now_s=100.0, ttl_s=1.0)
    ledger.verify_and_record("new_entry", now_s=105.0, ttl_s=10.0)


def test_override_receipt_recomputes_canonical_bytes_and_blocks_bool_as_num():
    secret = "override-secret-key-1234567890"
    rec = create_override_lineage_receipt(
        tool_name="run_job",
        actor_id="agent_1",
        reviewer_id="rev_1",
        proposed_args={"limit": 100},
        approved_args={"limit": 10},
        secret_key=secret,
    )
    assert verify_override_lineage_receipt(rec, secret) is True

    tampered = OverrideLineageReceipt(
        tool_name=rec.tool_name,
        actor_id="agent_spoofed",
        reviewer_id=rec.reviewer_id,
        proposed_args_digest=rec.proposed_args_digest,
        approved_args_digest=rec.approved_args_digest,
        overrides=rec.overrides,
        override_occurred=rec.override_occurred,
        canonical_payload_bytes=rec.canonical_payload_bytes,
        hmac_signature=rec.hmac_signature,
        receipt_qualifier=rec.receipt_qualifier,
    )
    assert verify_override_lineage_receipt(tampered, secret) is False

    rule: dict = {}
    _apply_rule_to_leaf(rule, ParameterOverrideEntry("$.flag", "VALUE_CLAMPED", 5, True))
    assert "maximum" not in rule

    # Safe handling of bare "$" path
    dummy = OverrideLineageReceipt(
        tool_name="t",
        actor_id="a",
        reviewer_id="r",
        proposed_args_digest="p",
        approved_args_digest="q",
        overrides=(ParameterOverrideEntry("$", "KEY_REMOVED", 1, None),),
        override_occurred=True,
        canonical_payload_bytes=b"",
        hmac_signature="",
    )
    assert synthesize_json_schema_patch([dummy])["properties"] == {}
