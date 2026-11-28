"""Tighten-only policy merger and default baseline policy."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from agentgate.policies.schema import PolicyDocument

_ACTION_RANK = {"allow": 0, "flag": 1, "redact": 2, "block": 3}
_RISK_RANK = {"low": 0, "medium": 1, "high": 2}
_FAIL_RANK = {"fail_open": 0, "fail_closed": 1}


def _stricter_action(a: str, b: str) -> str:
    return a if _ACTION_RANK.get(a, 0) >= _ACTION_RANK.get(b, 0) else b


def _stricter_risk(a: str, b: str) -> str:
    return a if _RISK_RANK.get(a, 0) >= _RISK_RANK.get(b, 0) else b


def _stricter_fail(a: str, b: str) -> str:
    return a if _FAIL_RANK.get(a, 0) >= _FAIL_RANK.get(b, 0) else b


def _tighten_arg_constraint(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    res = deepcopy(base)
    if "enum" in over and over["enum"] is not None:
        res["enum"] = [x for x in base["enum"] if x in over["enum"]] if base.get("enum") is not None else list(over["enum"])
    if "domain_allowlist" in over and over["domain_allowlist"] is not None:
        if base.get("domain_allowlist") is not None:
            over_set = {d.lower() for d in over["domain_allowlist"]}
            res["domain_allowlist"] = [d for d in base["domain_allowlist"] if d.lower() in over_set]
        else:
            res["domain_allowlist"] = list(over["domain_allowlist"])
    if "max" in over and over["max"] is not None:
        res["max"] = min(base["max"], over["max"]) if base.get("max") is not None else over["max"]
    if "min" in over and over["min"] is not None:
        res["min"] = max(base["min"], over["min"]) if base.get("min") is not None else over["min"]
    if "max_length" in over and over["max_length"] is not None:
        res["max_length"] = min(base["max_length"], over["max_length"]) if base.get("max_length") is not None else over["max_length"]
    return res


def _tighten_tool(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    res = deepcopy(base)
    if "allow" in over:
        res["allow"] = bool(base.get("allow", True)) and bool(over["allow"])
    if "risk" in over:
        res["risk"] = _stricter_risk(base.get("risk", "low"), over["risk"])
    if "args" in over:
        merged_args = deepcopy(base.get("args", {}))
        for arg_name, constraint in over["args"].items():
            if arg_name in merged_args:
                merged_args[arg_name] = _tighten_arg_constraint(merged_args[arg_name], constraint)
            else:
                merged_args[arg_name] = deepcopy(constraint)
        res["args"] = merged_args
    if "approval" in over and over["approval"] is not None:
        if base.get("approval"):
            res["approval"] = deepcopy(base["approval"])
            if "timeout_s" in over["approval"]:
                res["approval"]["timeout_s"] = min(base["approval"].get("timeout_s", 900), over["approval"]["timeout_s"])
        else:
            res["approval"] = deepcopy(over["approval"])
    return res


def merge_policy_dicts(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Merge two policy dicts such that override can only tighten rules, never loosen."""
    res = deepcopy(base)
    if "name" in override:
        res["name"] = override["name"]
    if "on_gate_error" in override:
        res["on_gate_error"] = _stricter_fail(res.get("on_gate_error", "fail_closed"), override["on_gate_error"])

    if "content" in override:
        bc = res.setdefault("content", {})
        oc = override["content"]
        if "on_error" in oc:
            bc["on_error"] = _stricter_fail(bc.get("on_error", "fail_open"), oc["on_error"])
        if "input" in oc:
            bi = bc.setdefault("input", {})
            oi = oc["input"]
            if "max_length" in oi:
                bi["max_length"] = min(bi.get("max_length", 4000), oi["max_length"])
            if "injection" in oi:
                binj = bi.setdefault("injection", {})
                oinj = oi["injection"]
                if "threshold" in oinj:
                    binj["threshold"] = min(binj.get("threshold", 0.85), oinj["threshold"])
                if "action" in oinj:
                    binj["action"] = _stricter_action(binj.get("action", "block"), oinj["action"])
        if "output" in oc:
            bo = bc.setdefault("output", {})
            oo = oc["output"]
            if "pii" in oo:
                bpii = bo.setdefault("pii", {})
                opii = oo["pii"]
                if "entities" in opii:
                    bpii["entities"] = sorted(set(bpii.get("entities", [])) | set(opii["entities"]))
                if "action" in opii:
                    bpii["action"] = _stricter_action(bpii.get("action", "redact"), opii["action"])
            if "secrets" in oo and "action" in oo["secrets"]:
                bsec = bo.setdefault("secrets", {})
                bsec["action"] = _stricter_action(bsec.get("action", "block"), oo["secrets"]["action"])
        if "tool_results" in oc:
            btr = bc.setdefault("tool_results", {})
            otr = oc["tool_results"]
            if "scan" in otr:
                btr["scan"] = bool(btr.get("scan", True)) or bool(otr["scan"])
            if "injection_threshold" in otr:
                btr["injection_threshold"] = min(btr.get("injection_threshold", 0.70), otr["injection_threshold"])
            if "action" in otr:
                btr["action"] = _stricter_action(btr.get("action", "flag"), otr["action"])

    if "agents" in override:
        ba = res.setdefault("agents", {})
        for agent_id, oa in override["agents"].items():
            if agent_id not in ba:
                ba[agent_id] = deepcopy(oa)
                continue
            cur_a = ba[agent_id]
            if "default" in oa:
                cur_a["default"] = "deny" if (cur_a.get("default", "deny") == "deny" or oa["default"] == "deny") else "allow"
            if "rate_limit" in oa:
                rl = cur_a.setdefault("rate_limit", {})
                for k in ("calls_per_minute", "calls_per_session"):
                    if k in oa["rate_limit"]:
                        rl[k] = min(rl.get(k, oa["rate_limit"][k]), oa["rate_limit"][k])
            if "tools" in oa:
                bt = cur_a.setdefault("tools", {})
                for tname, tpol in oa["tools"].items():
                    bt[tname] = _tighten_tool(bt[tname], tpol) if tname in bt else deepcopy(tpol)
    return res


def merge_policies(*layers: dict[str, Any]) -> PolicyDocument:
    """Merge system -> agency -> tenant -> agent policy layers (tighten-only)."""
    merged = PolicyDocument().model_dump()
    for layer in layers:
        if layer:
            merged = merge_policy_dicts(merged, layer)
    return PolicyDocument.model_validate(merged)
