//! Differential test of the Access PDP (`src/pdp`) against the Lean model's
//! executable oracle (`proofs/pdp`, `lake exe pdp-oracle`).
//!
//! The Lean model is proved to satisfy the PDP's security properties
//! (`proofs/pdp/Pdp/Spec.lean`). These tests generate random policies,
//! entitlements and requests, run each through `AccessPdp` and the oracle,
//! and compare the results in two tiers:
//!
//! - **decisions** (the security contract): construction accepted or
//!   rejected, result kind, error kind;
//! - **diagnostics**: the sorted failure list, compared only when the
//!   decisions agree.
//!
//! The tiers are separate tests, so a diagnostic difference is never shrunk
//! into, or mistaken for, a wrong decision.
//!
//! Ignored by default. To run:
//!
//! ```sh
//! (cd proofs/pdp && lake build pdp-oracle)
//! PDP_LEAN_ORACLE=$PWD/proofs/pdp/.lake/build/bin/pdp-oracle \
//!     cargo test --test pdp_lean_oracle -- --ignored --nocapture
//! ```
//!
//! `PROPTEST_CASES` overrides the case count (default 10,000). On a mismatch
//! the shrunk case is printed as one JSON line; replay it with
//! `PDP_LEAN_CASE='<line>'` and the `replay_case` test, or pipe it into the
//! oracle directly.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use opentdf::pdp::{
    AccessDecision, AccessPdp, Action, Attribute, AttributeRule, NormalizedEntitlements, PdpError,
    PdpOptions, Value,
};
use proptest::prelude::*;
use proptest::sample::{select, subsequence};
use proptest::test_runner::{Config, TestCaseError, TestError, TestRunner};
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------- cases --

/// One attribute definition, in the oracle's input format.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AttrCase {
    fqn: String,
    /// `unspecified`, `all_of`, `any_of` or `hierarchy`.
    rule: String,
    values: Vec<String>,
}

/// One differential case: one JSON line of oracle input.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Case {
    attributes: Vec<AttrCase>,
    entitlements: BTreeMap<String, Vec<String>>,
    action: String,
    resources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct FailureOut {
    fqn: String,
    action: String,
}

/// A result, in the oracle's output format.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Outcome {
    construct: String,
    result: String,
    error_kind: Option<String>,
    failures: Vec<FailureOut>,
}

impl Outcome {
    /// The security-contract tier.
    fn decision(&self) -> (&str, &str, Option<&str>) {
        (&self.construct, &self.result, self.error_kind.as_deref())
    }
}

// --------------------------------------------------------------- the PDP --

fn rule(s: &str) -> AttributeRule {
    match s {
        "all_of" => AttributeRule::AllOf,
        "any_of" => AttributeRule::AnyOf,
        "hierarchy" => AttributeRule::Hierarchy,
        _ => AttributeRule::Unspecified,
    }
}

fn error_kind(e: &PdpError) -> String {
    match e {
        PdpError::InvalidAttributeDefinition(_) => "invalid_attribute_definition",
        PdpError::InvalidAction(_) => "invalid_action",
        PdpError::InvalidResource(_) => "invalid_resource",
        PdpError::UnspecifiedRule(_) => "unspecified_rule",
    }
    .to_string()
}

fn rust_outcome(case: &Case) -> Outcome {
    let attributes = case
        .attributes
        .iter()
        .map(|a| Attribute {
            fqn: a.fqn.clone(),
            rule: rule(&a.rule),
            values: a
                .values
                .iter()
                .map(|v| Value {
                    fqn: v.clone(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        })
        .collect();
    let pdp = match AccessPdp::new(attributes, PdpOptions::default()) {
        Ok(pdp) => pdp,
        Err(e) => {
            return Outcome {
                construct: "error".into(),
                result: "error".into(),
                error_kind: Some(error_kind(&e)),
                failures: vec![],
            };
        }
    };
    let entitlements: HashMap<String, Vec<String>> =
        case.entitlements.clone().into_iter().collect();
    let action = Action::new(case.action.clone());
    let checked = pdp.check(&entitlements, &action, &case.resources);
    // check_normalized on entitlements normalized from the owned map (the
    // other From impl) must give the same answer as check.
    let normalized = NormalizedEntitlements::from(entitlements);
    assert_eq!(
        format!("{:?}", sorted(&checked)),
        format!(
            "{:?}",
            sorted(&pdp.check_normalized(&normalized, &action, &case.resources))
        ),
        "check and check_normalized disagree"
    );
    let (result, error_kind, mut failures) = match checked {
        Ok(AccessDecision::Allow) => ("allow", None, vec![]),
        Ok(AccessDecision::Deny { failures }) => (
            "deny",
            None,
            failures
                .into_iter()
                .map(|f| FailureOut {
                    fqn: f.attribute_value_fqn,
                    action: f.action_name,
                })
                .collect(),
        ),
        Err(e) => ("error", Some(error_kind(&e)), vec![]),
    };
    failures.sort();
    Outcome {
        construct: "ok".into(),
        result: result.into(),
        error_kind,
        failures,
    }
}

/// A check result with its failures in a fixed order, for comparing two calls.
fn sorted(r: &Result<AccessDecision, PdpError>) -> Result<Vec<(String, String)>, String> {
    match r {
        Ok(AccessDecision::Allow) => Ok(vec![]),
        Ok(AccessDecision::Deny { failures }) => {
            let mut f: Vec<(String, String)> = failures
                .iter()
                .map(|f| (f.attribute_value_fqn.clone(), f.action_name.clone()))
                .collect();
            f.sort();
            f.insert(0, ("deny".into(), String::new()));
            Ok(f)
        }
        Err(e) => Err(error_kind(e)),
    }
}

// ---------------------------------------------------------------- oracle --

/// The Lean oracle, spawned once and fed one case per line.
struct Oracle {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Oracle {
    fn spawn() -> Self {
        let path = std::env::var("PDP_LEAN_ORACLE")
            .expect("set PDP_LEAN_ORACLE to proofs/pdp/.lake/build/bin/pdp-oracle");
        let mut child = Command::new(&path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot start the Lean oracle at {path}: {e}"));
        let stdin = child.stdin.take().expect("oracle stdin");
        let stdout = BufReader::new(child.stdout.take().expect("oracle stdout"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn run(&mut self, case: &Case) -> Result<Outcome, String> {
        let line = serde_json::to_string(case).map_err(|e| e.to_string())?;
        writeln!(self.stdin, "{line}").map_err(|e| format!("writing to the oracle: {e}"))?;
        self.stdin
            .flush()
            .map_err(|e| format!("writing to the oracle: {e}"))?;
        let mut out = String::new();
        self.stdout
            .read_line(&mut out)
            .map_err(|e| format!("reading from the oracle: {e}"))?;
        let mut outcome: Outcome = serde_json::from_str(&out)
            .map_err(|e| format!("unexpected oracle output {out:?}: {e}"))?;
        outcome.failures.sort();
        Ok(outcome)
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ------------------------------------------------------------ generators --

// Small alphabets, so FQNs collide: by ASCII case, across definitions
// (`a` and `a/value` both accept `a/value/value/q`), and on non-ASCII
// characters that full Unicode case folding would change but ASCII folding
// must not: U+0130 (İ), U+00DF (ß), U+212A (KELVIN SIGN), U+FB00 (ﬀ).
const DEF_BASES: &[&str] = &[
    "https://ex.com/attr/a",
    "https://ex.com/attr/b",
    "https://ex.com/attr/k",
    "https://ex.com/attr/\u{212A}",
    "a",
    "a/value",
];
const VALUE_NAMES: &[&str] = &[
    "x", "y", "i", "q", "value/q", "\u{130}", "\u{DF}", "ss", "\u{FB00}", "ff",
];
/// Value names `AccessPdp::new` must reject.
const BAD_VALUE_NAMES: &[&str] = &["", "p/value/q"];
/// Resource and entitlement FQNs that no generated definition declares.
const UNKNOWN_VALUES: &[&str] = &[
    "https://ex.com/attr/a/value/nope",
    "https://ex.com/attr/zz/value/x",
    "a/value/zz",
    "",
];
const ACTIONS: &[&str] = &["read", "READ", "Read", "write", "\u{212A}eep", "keep"];

/// Flip the ASCII case of the characters selected by `mask`.
fn mangle(s: &str, mask: u64) -> String {
    s.chars()
        .enumerate()
        .map(|(i, c)| {
            if (mask >> (i % 64)) & 1 == 1 {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            } else {
                c
            }
        })
        .collect()
}

/// Mostly lowercase; sometimes mixed case.
fn mask() -> impl Strategy<Value = u64> {
    prop_oneof![3 => Just(0u64), 1 => any::<u64>()]
}

fn rule_name() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        1 => Just("unspecified"),
        10 => Just("all_of"),
        10 => Just("any_of"),
        10 => Just("hierarchy"),
    ]
}

/// Ways to make a definition invalid.
#[derive(Debug, Clone)]
enum Corruption {
    None,
    EmptyFqn,
    BadValueName(usize),
    ForeignValue,
    DuplicateValue(u64),
}

fn corruption() -> impl Strategy<Value = Corruption> {
    prop_oneof![
        60 => Just(Corruption::None),
        1 => Just(Corruption::EmptyFqn),
        1 => (0..BAD_VALUE_NAMES.len()).prop_map(Corruption::BadValueName),
        1 => Just(Corruption::ForeignValue),
        1 => any::<u64>().prop_map(Corruption::DuplicateValue),
    ]
}

/// A definition with 0–5 values, in random order (the order is the
/// hierarchy for `hierarchy`).
fn attribute(base: &'static str) -> impl Strategy<Value = AttrCase> {
    (
        mask(),
        rule_name(),
        subsequence(VALUE_NAMES.to_vec(), 0..=5).prop_shuffle(),
        prop::collection::vec(mask(), 5),
        corruption(),
    )
        .prop_map(move |(def_mask, rule, names, masks, corruption)| {
            let mut fqn = mangle(base, def_mask);
            let mut values: Vec<String> = names
                .iter()
                .zip(&masks)
                .map(|(name, m)| mangle(&format!("{base}/value/{name}"), *m))
                .collect();
            match corruption {
                Corruption::None => {}
                Corruption::EmptyFqn => fqn.clear(),
                Corruption::BadValueName(i) => {
                    values.push(format!("{base}/value/{}", BAD_VALUE_NAMES[i]));
                }
                Corruption::ForeignValue => values.push("https://ex.com/attr/zz/value/x".into()),
                Corruption::DuplicateValue(m) => {
                    if let Some(first) = values.first() {
                        values.push(mangle(first, m));
                    }
                }
            }
            AttrCase {
                fqn,
                rule: rule.into(),
                values,
            }
        })
}

/// 0–4 definitions; sometimes one is repeated (in another case), which
/// `AccessPdp::new` must reject.
fn policy() -> impl Strategy<Value = Vec<AttrCase>> {
    let bases = prop_oneof![
        1 => Just(vec![]),
        9 => subsequence(DEF_BASES.to_vec(), 1..=4).prop_shuffle(),
    ];
    (bases, 0..20u8).prop_flat_map(|(mut bases, dup)| {
        if dup == 0
            && let Some(&first) = bases.first()
        {
            bases.push(first);
        }
        bases.into_iter().map(attribute).collect::<Vec<_>>()
    })
}

fn case() -> impl Strategy<Value = Case> {
    let action = prop_oneof![
        12 => select(ACTIONS).prop_map(String::from),
        1 => Just(String::new()),
    ];
    (policy(), action).prop_flat_map(|(attributes, action)| {
        let known: Vec<String> = attributes
            .iter()
            .flat_map(|a| a.values.iter().cloned())
            .collect();
        let unknown: Vec<String> = UNKNOWN_VALUES.iter().map(|s| s.to_string()).collect();
        let fqn = if known.is_empty() {
            select(unknown).boxed()
        } else {
            prop_oneof![15 => select(known), 1 => select(unknown)].boxed()
        };
        let fqn = (fqn, mask()).prop_map(|(s, m)| mangle(&s, m)).boxed();
        // Entitled actions: often the requested one (in any ASCII case), so
        // that requests are allowed often enough to exercise every rule.
        let requested = (Just(action.clone()), mask()).prop_map(|(a, m)| mangle(&a, m));
        let entitled_action = prop_oneof![
            6 => requested,
            6 => select(ACTIONS).prop_map(String::from),
            1 => Just(String::new()),
        ];
        // Keys that differ only in ASCII case stay separate here, so the PDP
        // has to merge them.
        let entitlements = prop::collection::vec(
            (fqn.clone(), prop::collection::vec(entitled_action, 0..=3)),
            0..=8,
        )
        .prop_map(|kvs| kvs.into_iter().collect::<BTreeMap<_, _>>());
        let resources = prop_oneof![
            1 => Just(vec![]),
            19 => prop::collection::vec(fqn, 1..=3),
        ];
        (Just(attributes), entitlements, Just(action), resources).prop_map(
            |(attributes, entitlements, action, resources)| Case {
                attributes,
                entitlements,
                action,
                resources,
            },
        )
    })
}

// ----------------------------------------------------------------- tests --

fn runner() -> TestRunner {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(10_000);
    TestRunner::new(Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    })
}

/// Counts of what the generated cases exercised, for the run summary.
#[derive(Default)]
struct Coverage(BTreeMap<String, u32>);

impl Coverage {
    fn record(&mut self, case: &Case, o: &Outcome) {
        let key = match (o.construct.as_str(), o.error_kind.as_deref()) {
            ("error", _) => "construct error".to_string(),
            (_, Some(kind)) => format!("check error: {kind}"),
            _ if o.result == "deny" => {
                let values: Vec<String> = case
                    .attributes
                    .iter()
                    .flat_map(|a| a.values.iter().map(|v| v.to_ascii_lowercase()))
                    .collect();
                if case
                    .resources
                    .iter()
                    .all(|r| values.contains(&r.to_ascii_lowercase()))
                {
                    "deny (rule)".to_string()
                } else {
                    "deny (unknown FQN)".to_string()
                }
            }
            _ => o.result.clone(),
        };
        *self.0.entry(key).or_default() += 1;
    }
}

fn finish(tier: &str, result: Result<(), TestError<Case>>, coverage: Coverage) {
    match result {
        Ok(()) => eprintln!(
            "{tier}: Rust and Lean agree; outcomes seen: {:?}",
            coverage.0
        ),
        Err(TestError::Fail(reason, case)) => panic!(
            "{tier} MISMATCH: {reason}\nshrunk case (replay with PDP_LEAN_CASE):\n{}",
            serde_json::to_string(&case).unwrap()
        ),
        Err(TestError::Abort(reason)) => panic!("{tier}: aborted: {reason}"),
    }
}

#[test]
#[ignore = "requires Lean oracle; set PDP_LEAN_ORACLE"]
fn decisions_match_lean_oracle() {
    let oracle = RefCell::new(Oracle::spawn());
    let coverage = RefCell::new(Coverage::default());
    let result = runner().run(&case(), |case| {
        let lean = oracle
            .borrow_mut()
            .run(&case)
            .map_err(TestCaseError::fail)?;
        let rust = rust_outcome(&case);
        if lean.decision() != rust.decision() {
            return Err(TestCaseError::fail(format!(
                "lean {:?}, rust {:?}",
                lean.decision(),
                rust.decision()
            )));
        }
        coverage.borrow_mut().record(&case, &rust);
        Ok(())
    });
    finish("DECISION", result, coverage.into_inner());
}

#[test]
#[ignore = "requires Lean oracle; set PDP_LEAN_ORACLE"]
fn diagnostics_match_lean_oracle() {
    let oracle = RefCell::new(Oracle::spawn());
    let coverage = RefCell::new(Coverage::default());
    let result = runner().run(&case(), |case| {
        let lean = oracle
            .borrow_mut()
            .run(&case)
            .map_err(TestCaseError::fail)?;
        let rust = rust_outcome(&case);
        // Decision mismatches are the other test's job.
        if lean.decision() == rust.decision() && lean.failures != rust.failures {
            return Err(TestCaseError::fail(format!(
                "failures: lean {:?}, rust {:?}",
                lean.failures, rust.failures
            )));
        }
        coverage.borrow_mut().record(&case, &rust);
        Ok(())
    });
    finish("DIAGNOSTIC", result, coverage.into_inner());
}

#[test]
#[ignore = "replays PDP_LEAN_CASE through the Lean oracle and the Rust PDP"]
fn replay_case() {
    let Ok(line) = std::env::var("PDP_LEAN_CASE") else {
        eprintln!("PDP_LEAN_CASE is not set; nothing to replay");
        return;
    };
    let case: Case = serde_json::from_str(&line).expect("PDP_LEAN_CASE is not a case");
    let lean = Oracle::spawn().run(&case).expect("oracle");
    let rust = rust_outcome(&case);
    eprintln!("lean: {lean:?}\nrust: {rust:?}");
    assert_eq!(lean, rust);
}
