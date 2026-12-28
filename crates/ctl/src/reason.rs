// SPDX-License-Identifier: Apache-2.0
//! Reasons for rejection, for people and for programs.
use openpar_core::{capability::Refusal, Category, Details, Finding};
use std::fmt::Write;

/// One reason. `line` starts with the stable code and has every value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reason {
    pub line: String,
    details: Details,
}

impl From<&Finding> for Reason {
    fn from(f: &Finding) -> Self {
        Self {
            line: f.to_string(),
            details: f.details(),
        }
    }
}
impl From<&Refusal<'_>> for Reason {
    fn from(r: &Refusal) -> Self {
        Self {
            line: r.to_string(),
            details: r.details(),
        }
    }
}
/// For reasons about files and usage. The text has to start with a code.
impl From<String> for Reason {
    fn from(line: String) -> Self {
        let code = line.split([' ', '\n']).next().unwrap_or_default();
        let known = FILES.iter().find(|(c, _)| *c == code);
        let (code, explanation) = *known.unwrap_or(&("E_INTERNAL", "Please report this."));
        Self {
            line,
            details: Details {
                code,
                category: match code {
                    "E_PROFILE_REQUIRED" | "E_EVIDENCE_UNVERIFIED" => {
                        Some(Category::InsufficientEvidence)
                    }
                    _ => None,
                },
                explanation,
                ..Details::default()
            },
        }
    }
}
impl From<&str> for Reason {
    fn from(line: &str) -> Self {
        line.to_string().into()
    }
}

/// Codes that belong to this tool and not to the model.
pub const FILES: &[(&str, &str)] = &[
    ("E_USAGE", "The command line was not understood."),
    ("E_FILE", "A file could not be read."),
    ("E_LIMIT", "Something is larger than this tool accepts or shows."),
    ("E_SCHEMA_VERSION", "The file is of another kind or version."),
    ("E_PARSE", "A row is unknown, malformed, repeated or over a limit, or a required row is missing."),
    ("E_PROFILE_REQUIRED", "The intent asks for runtime capabilities, which need a profile to judge."),
    ("E_EVIDENCE_UNVERIFIED", "Only a run of the model in this process speaks for the model. A file cannot."),
    ("E_INVENTORY_DRIFT", "The machine is not described as it was when the plan was made. The plan has to be resolved again."),
    ("E_PLAN_ALTERED", "The plan is not what this intent resolves to on this machine. A row was changed, added or removed."),
    ("E_INTENT_DRIFT", "The plan was made from another intent."),
    ("E_DECISION_STALE", "Something that the decision was based on has changed. It has to be made again."),
    ("E_IDENTITY_CONSTRUCTION", "The record names another construction of identities than the inventory has. It is never read as if it were of this one: the decision has to be made again."),
    ("E_ENVIRONMENT_UNKNOWN", "The discovery environment is neither linux nor uefi."),
    ("E_TOPOLOGY_NOT_CANONICAL", "Under construction 4 each core, die and socket is named by the smallest processor identifier in it, each processor is in exactly one die, a core in one die and a die in one socket."),
    ("E_NUMBERING_CONTRADICTORY", "The discovery environment's own numbers do not group the processors as the topology does, or name two processors alike."),
    ("E_DIFF_INVALID", "One of the two inventories cannot be read, so nothing was compared."),
    ("E_IMAGE_MISSING", "No file was given for an image that the intent names."),
    ("E_IMAGE_CHANGED", "The file is not the one that the intent names."),
    ("E_IMAGE_UNEXPECTED", "The intent names no such image, or the file was given twice."),
    ("E_REHEARSAL_FAILED", "The model did not behave as this capability demands."),
    ("E_CAPTURE_INCOMPLETE", "The capture lacks something that an inventory needs."),
    ("E_CAPTURE_DAMAGED", "A file of the capture is missing, new or changed since it was written."),
    ("E_CAPTURE_CONTRADICTORY", "Two parts of the capture do not agree."),
    ("E_CAPTURE_LEGACY", "The capture predates recorded provenance. It is read only when asked for explicitly."),
];

impl Reason {
    /// Whether it says that a check did not finish.
    pub fn unfinished(&self) -> bool {
        ["E_BUDGET_EXHAUSTED", "E_REASONS_TRUNCATED"].contains(&self.details.code)
    }
    pub fn json(&self) -> String {
        let d = &self.details;
        let mut out = String::from("{\"type\":\"reason\"");
        let mut field = |name: &str, value: Option<String>| {
            if let Some(v) = value {
                let _ = write!(out, ",\"{name}\":{}", quote(&v));
            }
        };
        field("code", Some(d.code.into()));
        field("category", d.category.map(|c| c.name().into()));
        field("partition", d.holder.map(|h| h.to_string()));
        field("resource", d.thing.map(|t| t.to_string()));
        field("conflicting_owner", d.conflict.map(|o| o.to_string()));
        field("through", d.through.map(|r| r.to_string()));
        field("dependency", d.dependency.map(|k| k.to_string()));
        field("capability", d.capability.map(|c| c.to_string()));
        field("evidence", d.evidence.map(Into::into));
        field("explanation", Some(d.explanation.into()));
        field("detail", Some(self.line.clone()));
        out.push('}');
        out
    }
    pub fn text(&self) -> String {
        let category = match self.details.category {
            Some(c) => format!("[{}] ", c.name()),
            None => String::new(),
        };
        format!(
            "Rejected: {}\n  {category}{}",
            self.line, self.details.explanation
        )
    }
}

pub fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
