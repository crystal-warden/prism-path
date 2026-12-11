// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Crystal Warden Supply Chain Labs LLC
//! The text the hook prints: the answer to a PreToolUse call and the small objects that answer the other events.
//!
//! Python prints `json.dumps(answer) + "\n"`, which spells a member as `"key": value`, separates members with `, `,
//! keeps the order they were put in and writes every character past ASCII as a `\uXXXX` escape. The objects here are
//! few and have a fixed shape, so each is written out in that order and only the strings are escaped.

use crate::core_image::DecisionKind;

/// The cause a hook that could not decide answers with.
pub const HOOK_ERROR: &str = "agent:hook-error";
/// The cause of an allowed shell command that cannot run inside the sandbox.
pub const SANDBOX_ERROR: &str = "agent:sandbox-unavailable";

/// `json.dumps` of one string: double quotes, and `\uXXXX` (a pair for a character past the plane) for what is not printable ASCII.
pub fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(character),
            _ => {
                let mut units = [0u16; 2];
                for unit in character.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

/// A PreToolUse answer: `permissionDecision` is `allow`, `deny` or `ask`, with its reason when it has one.
pub fn pre_tool_use(permission: &str, reason: Option<&str>) -> String {
    let reason = reason.map_or(String::new(), |text| format!(", \"permissionDecisionReason\": {}", json_string(text)));
    format!("{{\"hookSpecificOutput\": {{\"hookEventName\": \"PreToolUse\", \"permissionDecision\": \"{permission}\"{reason}}}}}")
}

/// `{"systemMessage": text}`, what an event that only reports what happened answers when it could not be recorded.
pub fn system_message(text: &str) -> String {
    format!("{{\"systemMessage\": {}}}", json_string(text))
}

/// `{}`, the answer to an event that was recorded.
pub const NOTHING: &str = "{}";

/// `"{code} {name}"` for a cause that has a code, the name alone otherwise (`claude_code._cause`).
fn cause_text(cause: &str, code: Option<i64>) -> String {
    match code {
        Some(code) => format!("{code} {cause}"),
        None => cause.to_string(),
    }
}

/// `claude_code.hook_answer` with `fill_receipt` applied: the answer for one decision. A refusal's reason names the
/// cause and the receipt, and so does the question that asks the person. Python writes a placeholder and replaces
/// it afterwards, which comes to the same text.
pub fn decision_answer(kind: DecisionKind, cause: Option<&str>, code: Option<i64>, receipt: &str) -> String {
    let cause = cause_text(cause.unwrap_or("None"), code);
    match kind {
        DecisionKind::Allow => pre_tool_use("allow", None),
        DecisionKind::Refuse => pre_tool_use("deny", Some(&format!("PrismPath refused this call: cause {cause}. It was not run. Receipt {receipt}."))),
        DecisionKind::Escalate => pre_tool_use("ask", Some(&format!("PrismPath asks you to decide this call: cause {cause}. Receipt {receipt}."))),
    }
}

/// `{index} of session {session}`, the id a reason names the receipt by.
pub fn receipt_id(session: &str, index: usize) -> String {
    format!("{index} of session {session}")
}

/// `decide.deny_answer`: the answer of a call that could not be decided, with the registered cause and the detail.
pub fn deny(detail: &str, cause: &str, code: Option<i64>) -> String {
    pre_tool_use(
        "deny",
        Some(&format!("PrismPath refused this call: cause {} ({detail}). It was not run. No receipt was written for it.", cause_text(cause, code))),
    )
}
