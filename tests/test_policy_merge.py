"""Tests for tighten-only policy merging."""

from agentgate.policies.engine import merge_policies


def test_tighten_only_merge_cannot_loosen() -> None:
    agency = {
        "name": "agency-baseline",
        "on_gate_error": "fail_closed",
        "content": {
            "input": {"max_length": 2000, "injection": {"threshold": 0.75, "action": "block"}},
            "on_error": "fail_closed",
        },
        "agents": {
            "support-bot": {
                "default": "deny",
                "rate_limit": {"calls_per_minute": 10, "calls_per_session": 50},
                "tools": {
                    "issue_refund": {"allow": True, "risk": "high", "args": {"amount": {"max": 1000}}},
                    "send_email": {"allow": False, "risk": "high"},
                },
            }
        },
    }
    tenant_attempt_loosen = {
        "on_gate_error": "fail_open",
        "content": {
            "input": {"max_length": 9000, "injection": {"threshold": 0.99, "action": "allow"}},
            "on_error": "fail_open",
        },
        "agents": {
            "support-bot": {
                "default": "allow",
                "rate_limit": {"calls_per_minute": 100, "calls_per_session": 500},
                "tools": {
                    "issue_refund": {"allow": True, "risk": "low", "args": {"amount": {"max": 5000}}},
                    "send_email": {"allow": True, "risk": "low"},
                },
            }
        },
    }

    merged = merge_policies(agency, tenant_attempt_loosen)
    assert merged.on_gate_error == "fail_closed"
    assert merged.content.on_error == "fail_closed"
    assert merged.content.input.max_length == 2000
    assert merged.content.input.injection.threshold == 0.75
    assert merged.content.input.injection.action == "block"

    bot = merged.agents["support-bot"]
    assert bot.default == "deny"
    assert bot.rate_limit.calls_per_minute == 10
    assert bot.rate_limit.calls_per_session == 50
    assert bot.tools["issue_refund"].risk == "high"
    assert bot.tools["issue_refund"].args["amount"].max == 1000
    assert bot.tools["send_email"].allow is False
