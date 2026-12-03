// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Keep checkout cleanup from deleting an earlier runner checkout.

use std::io::Read;
use std::path::Path;

use thiserror::Error;
use yaml_rust2::{Yaml, YamlLoader};

const MAX_WORKFLOW_BYTES: usize = 1_048_576;

#[derive(Debug, Error, PartialEq, Eq)]
enum CheckoutPolicyError {
    #[error("workflow could not be read")]
    Io,
    #[error("workflow exceeds the validation limit")]
    OversizedWorkflow,
    #[error("workflow is not valid YAML")]
    InvalidYaml,
    #[error("workflow has an unsupported structure")]
    InvalidWorkflow,
    #[error("checkout destinations must be static workspace paths")]
    UnresolvedCheckoutPath,
    #[error("checkout destination escapes the workspace")]
    EscapingCheckoutPath,
    #[error("later checkout can erase an earlier checkout")]
    UnsafeCheckoutOrder,
}

fn field<'a>(value: &'a Yaml, name: &str) -> Result<Option<&'a Yaml>, CheckoutPolicyError> {
    let mapping = value
        .as_hash()
        .ok_or(CheckoutPolicyError::InvalidWorkflow)?;
    // YAML aliases are resolved by the parser. Merge keys require separate
    // precedence rules and must not hide a checkout or its destination.
    if mapping.contains_key(&Yaml::String("<<".to_owned())) {
        return Err(CheckoutPolicyError::InvalidWorkflow);
    }
    Ok(mapping.get(&Yaml::String(name.to_owned())))
}

fn destination(value: &str) -> Result<Vec<String>, CheckoutPolicyError> {
    let value = value.trim();
    if value.contains("${{") || value.contains(':') || value.chars().any(char::is_control) {
        return Err(CheckoutPolicyError::UnresolvedCheckoutPath);
    }
    // Model both runner path separators and case-insensitive filesystems so
    // changing the runner OS cannot turn distinct-looking paths into aliases.
    let portable = value.replace('\\', "/");
    if portable.starts_with('/') {
        return Err(CheckoutPolicyError::EscapingCheckoutPath);
    }
    let mut segments = Vec::new();
    for segment in portable.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments
                    .pop()
                    .ok_or(CheckoutPolicyError::EscapingCheckoutPath)?;
            }
            segment => {
                if segment.ends_with([' ', '.']) {
                    return Err(CheckoutPolicyError::UnresolvedCheckoutPath);
                }
                segments.push(segment.to_lowercase());
            }
        }
    }
    Ok(segments)
}

fn validate_checkout_order(source: &str) -> Result<(), CheckoutPolicyError> {
    if source.len() > MAX_WORKFLOW_BYTES {
        return Err(CheckoutPolicyError::OversizedWorkflow);
    }
    let documents =
        YamlLoader::load_from_str(source).map_err(|_| CheckoutPolicyError::InvalidYaml)?;
    if documents.len() != 1 {
        return Err(CheckoutPolicyError::InvalidWorkflow);
    }
    let document = documents
        .first()
        .ok_or(CheckoutPolicyError::InvalidWorkflow)?;
    let jobs = field(document, "jobs")?
        .and_then(Yaml::as_hash)
        .ok_or(CheckoutPolicyError::InvalidWorkflow)?;
    for job in jobs.values() {
        let Some(steps) = field(job, "steps")? else {
            // Reusable-workflow jobs run on separate runners. Their local
            // workflow files are inspected independently by the inventory test.
            if field(job, "uses")?.and_then(Yaml::as_str).is_some() {
                continue;
            }
            return Err(CheckoutPolicyError::InvalidWorkflow);
        };
        let steps = steps.as_vec().ok_or(CheckoutPolicyError::InvalidWorkflow)?;
        let mut earlier: Vec<Vec<String>> = Vec::new();
        for step in steps {
            let Some(action) = field(step, "uses")? else {
                continue;
            };
            let action = action
                .as_str()
                .ok_or(CheckoutPolicyError::InvalidWorkflow)?;
            if !action
                .split('@')
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case("actions/checkout"))
            {
                continue;
            }
            let path = match field(step, "with")? {
                Some(inputs) => field(inputs, "path")?
                    .map(|value| {
                        value
                            .as_str()
                            .ok_or(CheckoutPolicyError::UnresolvedCheckoutPath)
                    })
                    .transpose()?
                    .unwrap_or("."),
                None => ".",
            };
            let current = destination(path)?;
            // Checkout may clean or recreate its destination. A parent checkout
            // must therefore precede its nested runner, even with clean: false.
            // Conditions are treated conservatively: either step may execute.
            if earlier.iter().any(|path| path.starts_with(&current)) {
                return Err(CheckoutPolicyError::UnsafeCheckoutOrder);
            }
            earlier.push(current);
        }
    }
    Ok(())
}

fn read_workflow(path: &Path) -> Result<String, CheckoutPolicyError> {
    let limit = MAX_WORKFLOW_BYTES
        .checked_add(1)
        .and_then(|value| u64::try_from(value).ok())
        .ok_or(CheckoutPolicyError::OversizedWorkflow)?;
    let file = std::fs::File::open(path).map_err(|_| CheckoutPolicyError::Io)?;
    let mut source = String::new();
    file.take(limit)
        .read_to_string(&mut source)
        .map_err(|_| CheckoutPolicyError::Io)?;
    Ok(source)
}

#[test]
fn every_wallet_workflow_preserves_earlier_checkouts() -> Result<(), CheckoutPolicyError> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or(CheckoutPolicyError::InvalidWorkflow)?;
    let workflows =
        std::fs::read_dir(root.join(".github/workflows")).map_err(|_| CheckoutPolicyError::Io)?;
    let mut checked = 0_u32;
    for entry in workflows {
        let path = entry.map_err(|_| CheckoutPolicyError::Io)?.path();
        if !matches!(
            path.extension().and_then(|value| value.to_str()),
            Some("yml" | "yaml")
        ) {
            continue;
        }
        let source = read_workflow(&path)?;
        assert_eq!(
            validate_checkout_order(&source),
            Ok(()),
            "{}",
            path.display()
        );
        checked = checked
            .checked_add(1)
            .ok_or(CheckoutPolicyError::InvalidWorkflow)?;
    }
    assert!(checked > 0);
    Ok(())
}

fn workflow(steps: &str) -> String {
    format!("name: Checkout policy fixture\non: workflow_dispatch\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n{steps}")
}

#[test]
fn source_before_nested_runner_is_safe() {
    let source = workflow("      - uses: actions/checkout@v7\n        with: {path: wallet}\n      - uses: actions/checkout@v7\n        with: {path: wallet/.release-readiness}\n");
    assert_eq!(validate_checkout_order(&source), Ok(()));
}

#[test]
fn source_after_nested_runner_is_rejected_even_without_clean() {
    for clean in ["true", "false"] {
        let source = workflow(&format!("      - uses: actions/checkout@v7\n        with: {{path: wallet/.privacy-runner}}\n      - uses: actions/checkout@v7\n        with: {{path: wallet, clean: {clean}}}\n"));
        assert_eq!(
            validate_checkout_order(&source),
            Err(CheckoutPolicyError::UnsafeCheckoutOrder)
        );
    }
}

#[test]
fn default_workspace_checkout_cannot_follow_a_runner() {
    let source = workflow("      - uses: actions/checkout@v7\n        with: {path: .privacy-runner}\n      - uses: actions/checkout@v7\n");
    assert_eq!(
        validate_checkout_order(&source),
        Err(CheckoutPolicyError::UnsafeCheckoutOrder)
    );
}

#[test]
fn sibling_paths_and_shared_name_prefixes_are_safe_in_either_order() {
    for paths in [
        ["wallet", "wallet-tools"],
        ["wallet-tools", "wallet"],
        ["source", "privacy-runner"],
    ] {
        let source = workflow(&format!("      - uses: actions/checkout@v7\n        with: {{path: {}}}\n      - uses: actions/checkout@v7\n        with: {{path: {}}}\n", paths[0], paths[1]));
        assert_eq!(validate_checkout_order(&source), Ok(()));
    }
}

#[test]
fn equivalent_destinations_cannot_bypass_the_order_guard() {
    for later in [
        "wallet",
        "./wallet/",
        "wallet/source/..",
        "WALLET",
        "wallet\\\\source\\\\..",
    ] {
        let source = workflow(&format!("      - uses: actions/checkout@v7\n        with: {{path: wallet/.privacy-runner}}\n      - uses: actions/checkout@v7\n        with: {{path: '{later}'}}\n"));
        assert_eq!(
            validate_checkout_order(&source),
            Err(CheckoutPolicyError::UnsafeCheckoutOrder)
        );
    }
}

#[test]
fn flow_style_and_aliases_cannot_hide_a_parent_checkout() {
    let flow = "jobs: {test: {steps: [{uses: actions/checkout@v7, with: {path: wallet/runner}}, {uses: actions/checkout@v7, with: {path: wallet}}]}}";
    assert_eq!(
        validate_checkout_order(flow),
        Err(CheckoutPolicyError::UnsafeCheckoutOrder)
    );
    let alias = "env: {ROOT: &source wallet}\njobs:\n  test:\n    steps:\n      - uses: actions/checkout@v7\n        with: {path: wallet/runner}\n      - uses: actions/checkout@v7\n        with: {path: *source}\n";
    assert_eq!(
        validate_checkout_order(alias),
        Err(CheckoutPolicyError::UnsafeCheckoutOrder)
    );
}

#[test]
fn different_jobs_have_independent_workspaces() {
    let source = "jobs: {first: {steps: [{uses: actions/checkout@v7}]}, second: {steps: [{uses: actions/checkout@v7}]}}";
    assert_eq!(validate_checkout_order(source), Ok(()));
}

#[test]
fn unresolved_or_escaping_destinations_fail_closed() {
    for path in [
        "${{ inputs.path }}",
        "/outside",
        "../outside",
        "wallet/../../outside",
        "C:\\outside",
    ] {
        let source = workflow(&format!(
            "      - uses: actions/checkout@v7\n        with: {{path: '{path}'}}\n"
        ));
        assert!(matches!(
            validate_checkout_order(&source),
            Err(CheckoutPolicyError::UnresolvedCheckoutPath
                | CheckoutPolicyError::EscapingCheckoutPath)
        ));
    }
}

#[test]
fn merge_keys_and_invalid_yaml_fail_closed() {
    let merged = "jobs: {test: {steps: [{<<: {uses: actions/checkout@v7, with: {path: wallet}}}]}}";
    assert_eq!(
        validate_checkout_order(merged),
        Err(CheckoutPolicyError::InvalidWorkflow)
    );
    assert_eq!(
        validate_checkout_order("jobs: ["),
        Err(CheckoutPolicyError::InvalidYaml)
    );
}

#[test]
fn oversized_configuration_is_rejected_before_parsing() -> Result<(), CheckoutPolicyError> {
    let length = MAX_WORKFLOW_BYTES
        .checked_add(1)
        .ok_or(CheckoutPolicyError::OversizedWorkflow)?;
    let source = " ".repeat(length);
    assert_eq!(
        validate_checkout_order(&source),
        Err(CheckoutPolicyError::OversizedWorkflow)
    );
    Ok(())
}
