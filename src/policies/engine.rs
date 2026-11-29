use std::collections::BTreeSet;

use crate::policies::schema::{
    AgentPolicy, ArgConstraint, DefaultAccess, PolicyDocument, ToolPolicy,
};

fn tighten_arg(base: &ArgConstraint, over: &ArgConstraint) -> ArgConstraint {
    let enum_values = match (&base.enum_values, &over.enum_values) {
        (Some(b), Some(o)) => Some(b.iter().filter(|x| o.contains(x)).cloned().collect()),
        (Some(b), None) => Some(b.clone()),
        (None, Some(o)) => Some(o.clone()),
        (None, None) => None,
    };
    let domain_allowlist = match (&base.domain_allowlist, &over.domain_allowlist) {
        (Some(b), Some(o)) => {
            let over_lower: Vec<String> = o.iter().map(|d| d.to_lowercase()).collect();
            Some(
                b.iter()
                    .filter(|d| over_lower.contains(&d.to_lowercase()))
                    .cloned()
                    .collect(),
            )
        }
        (Some(b), None) => Some(b.clone()),
        (None, Some(o)) => Some(o.clone()),
        (None, None) => None,
    };
    let min = match (base.min, over.min) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let max = match (base.max, over.max) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let max_length = match (base.max_length, over.max_length) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    ArgConstraint {
        enum_values,
        min,
        max,
        domain_allowlist,
        max_length,
    }
}

fn tighten_tool(base: &ToolPolicy, over: &ToolPolicy) -> ToolPolicy {
    let mut args = base.args.clone();
    for (k, v) in &over.args {
        args.entry(k.clone())
            .and_modify(|cur| *cur = tighten_arg(cur, v))
            .or_insert_with(|| v.clone());
    }
    let approval = match (&base.approval, &over.approval) {
        (Some(b), Some(o)) => {
            let mut merged = b.clone();
            merged.timeout_s = b.timeout_s.min(o.timeout_s);
            Some(merged)
        }
        (Some(b), None) => Some(b.clone()),
        (None, Some(o)) => Some(o.clone()),
        (None, None) => None,
    };
    ToolPolicy {
        allow: base.allow && over.allow,
        risk: base.risk.max(over.risk),
        args,
        approval,
    }
}

pub fn tighten_pair(base: &PolicyDocument, over: &PolicyDocument) -> PolicyDocument {
    let mut res = base.clone();
    res.name = over.name.clone();
    res.on_gate_error = base.on_gate_error.max(over.on_gate_error);
    res.content.on_error = base.content.on_error.max(over.content.on_error);
    res.content.input.max_length = base.content.input.max_length.min(over.content.input.max_length);
    res.content.input.injection.threshold = base
        .content
        .input
        .injection
        .threshold
        .min(over.content.input.injection.threshold);
    res.content.input.injection.action = base
        .content
        .input
        .injection
        .action
        .max(over.content.input.injection.action);

    let mut entities: BTreeSet<String> = base.content.output.pii.entities.iter().cloned().collect();
    entities.extend(over.content.output.pii.entities.iter().cloned());
    res.content.output.pii.entities = entities.into_iter().collect();
    res.content.output.pii.action = base
        .content
        .output
        .pii
        .action
        .max(over.content.output.pii.action);
    res.content.output.secrets.action = base
        .content
        .output
        .secrets
        .action
        .max(over.content.output.secrets.action);

    res.content.tool_results.scan = base.content.tool_results.scan || over.content.tool_results.scan;
    res.content.tool_results.injection_threshold = base
        .content
        .tool_results
        .injection_threshold
        .min(over.content.tool_results.injection_threshold);
    res.content.tool_results.action = base
        .content
        .tool_results
        .action
        .max(over.content.tool_results.action);

    for (agent_id, oa) in &over.agents {
        res.agents
            .entry(agent_id.clone())
            .and_modify(|cur: &mut AgentPolicy| {
                cur.default = if cur.default == DefaultAccess::Deny || oa.default == DefaultAccess::Deny {
                    DefaultAccess::Deny
                } else {
                    DefaultAccess::Allow
                };
                cur.rate_limit.calls_per_minute =
                    cur.rate_limit.calls_per_minute.min(oa.rate_limit.calls_per_minute);
                cur.rate_limit.calls_per_session =
                    cur.rate_limit.calls_per_session.min(oa.rate_limit.calls_per_session);
                for (tname, tpol) in &oa.tools {
                    cur.tools
                        .entry(tname.clone())
                        .and_modify(|bt| *bt = tighten_tool(bt, tpol))
                        .or_insert_with(|| tpol.clone());
                }
            })
            .or_insert_with(|| oa.clone());
    }
    res
}

pub fn merge_policies(layers: &[PolicyDocument]) -> PolicyDocument {
    let mut merged = PolicyDocument::default();
    for layer in layers {
        merged = tighten_pair(&merged, layer);
    }
    merged
}
