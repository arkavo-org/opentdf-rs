# Lean 4 model of the Access PDP

A Lean 4 model of `src/pdp/` (`AccessPdp::new` and `AccessPdp::check`), with the
security properties stated as theorems. The Rust engine will be differentially tested
against the model's executable form. This follows the Cedar approach: a Lean model,
proofs, and random differential testing against the production Rust. Nothing is
extracted from Rust.

Status: **checkpoint 1**. The model and the theorem statements are in place. Every
theorem is still `sorry`.

## Layout

| File | Contents |
|---|---|
| `Pdp/Ascii.lean` | `asciiLower`, Rust's `to_ascii_lowercase` (A–Z only) |
| `Pdp/Model.lean` | `Attribute`, `Policy`, `WellFormed`, `validate`, `Entitlements`, `Holds`, `check` |
| `Pdp/Examples.lean` | `#guard` cases that reproduce `src/pdp/tests.rs`, plus edge cases |
| `Pdp/Spec.lean` | Theorem statements (the specification) |

Core Lean only: no Mathlib, no Batteries.

## Build

```sh
brew install elan-init      # once; lean-toolchain pins the Lean release
cd proofs/pdp
lake build
```

## How the model stays independent of `engine.rs`

The model is written from the doc comments on `AccessPdp::new` and `AccessPdp::check`,
the `pdp` module docs, and the Go reference (`evaluate.go`). It is not a
transliteration of the Rust:

- **No index or grouping maps.** The Rust builds a parent index and groups resource
  values by definition. The model filters the resource list once per definition, in
  policy order.
- **Entitlements through `Holds` only.** `Holds E v act` says that some key lowercases
  to `v` and one of its actions equals `act` up to ASCII case. Entitlements are an
  association list. Keys that collide are merged by quantifying over every entry,
  never by building a map.
- **Hierarchy as a scan.** The definition's values are walked from the highest. The
  first value that is held or referenced decides the rule. The Rust computes a
  minimum index and then searches the entitlements. Theorem 4 states the rule with
  indices, so proving it shows the two formulations agree.
- **No unreachable branches.** `Unspecified` and "value not in its definition" cannot
  happen in a well-formed policy. Theorem 3 proves this instead of modelling the
  branches.

## Spec gaps

These are behaviours of the Rust that no doc comment states. **Adopted** means the
model does what the Rust does, and a theorem or `#guard` pins it. **Decide** means the
model follows the Rust for now, pending a decision.

| ID | Behaviour | Go reference | Model | Pinned by |
|---|---|---|---|---|
| G1 | An unknown resource FQN short-circuits. The `Deny` lists exactly the unknown FQNs, lowercased, and no rule failures. | Denies with no failure entries | Adopted | `unknown_failures`, `#guard` |
| G2 | `EntitlementFailure.action_name` is the caller's spelling. `attribute_value_fqn` is lowercased. | Same, but no lowercasing | Adopted | `failures_sound` |
| G3 | A failing `Hierarchy` lists **every** referenced value, including values the entity holds the action on (for example a held `public` next to an unheld `secret`). | Lists only the values lacking the action | **Decide** | `#guard` |
| G4 | Failure order follows `HashMap` iteration and is nondeterministic. | Map order; also nondeterministic | Adopted as unordered. The model's order is policy order, then request order. The oracle sorts. | `perm_invariant` |
| G5 | With an empty action **and** an empty resource list, the error is `InvalidAction`. | Not applicable | Adopted | `check_invalidAction_iff` |
| G6 | Repeated resource FQNs repeat their failures. The failure list is a multiset. | Same | Adopted | `perm_invariant`, `dup_invariant` (the kind only) |
| G7 | `AccessPdp::new`'s doc does not list the validation rules: non-empty definition FQN; values shaped `<def>/value/<name>` with a non-empty `name` that contains no `/value/`; no duplicate definitions or values; no value shared across definitions; no `Unspecified` rule. They appear only in `validators.rs` comments and in tests. | Validated server-side | Adopted (`WellFormed`) | `validate_sound`, `validate_complete` |
| G8 | Stale doc: `check` says unspecified rules "produce an error". `new` rejects them, so `check` never returns `PdpError::UnspecifiedRule`. | Errors at evaluation | Adopted: rejected at construction | `wf_no_unspecified`, `check_error_iff` |
| G9 | Entitlement keys that collide under ASCII case are merged. This is stated in a code comment, not a doc comment. | Keys are case-sensitive | Adopted | `check_entitlements_equiv`, `holds_case_insensitive` |
| G10 | The docs for `Action` and `check` say "case-insensitive" without saying ASCII. The code uses `eq_ignore_ascii_case`. | `strings.EqualFold` (Unicode) | Adopted: ASCII | `case_insensitive` |
| G11 | `FullyQualifiedAttribute::fqn()` (`identifier.rs`) lowercases with Unicode `to_lowercase()`, but the PDP folds only ASCII. A policy built through it from a non-ASCII name (for example `İ`) is lowercased differently from the request's FQNs. That fails closed. | Not applicable | Out of scope (`identifier.rs`) | To file as an issue |

Also: `CLAUDE.md` asks for `REQUIREMENTS.md`, but it does not exist in the repo.

## Theorems

Every theorem is stated in `Pdp/Spec.lean` and is currently `sorry`. **WF** means the
theorem assumes `WellFormed p`.

| # | Lean name | WF | Rust behaviour | Tests in `src/pdp/tests.rs` |
|---|---|---|---|---|
| 0 | `validate_sound`, `validate_complete` | n/a | `AccessPdp::new`, `validate_attribute` | `rejects_construction_with_unspecified_rule`, `validator_*` |
| 1 | `unknown_denies`, `unknown_failures`, `empty_policy_denies` | no | `engine.rs:145-166` | `unknown_attribute_value_denies`, `empty_policy_denies_everything` |
| 2 | `check_error_iff`, `check_invalidAction_iff`, `check_invalidResource_iff` | no | `engine.rs:125-132` | `check_requires_action_name`, `check_requires_resource_fqn` |
| 3 | `wf_no_unspecified`, `wf_unique_parent` | yes | Why `engine.rs:192` and `engine.rs:276` cannot run | `validator_rejects_duplicate_definitions_and_values` |
| 4 | `allow_iff_rules_pass` | yes | `all_of_rule`, `any_of_rule`, `hierarchy_rule` | `hierarchy_*`, `all_of_requires_every_value`, `any_of_requires_at_least_one`, `combined_rules_all_must_pass`, `cross_namespace_resources_evaluate_independently` |
| 5 | `hierarchy_dominance`, `hierarchy_dominance_allow` | yes | `hierarchy_rule` | `hierarchy_grants_when_entitled_to_higher_value`, `hierarchy_with_multiple_resource_values_uses_highest` |
| 6 | `allow_mono` | no | `value_has_action` over the merged entitlements | `check_merges_actions_for_case_colliding_entitlement_keys` |
| 7 | `no_widening_without_anyOf`, `anyOf_widening_exists`, `anyOf_widening` | 7a no; 7b yes | `all_of_rule` and `hierarchy_rule` narrow; `any_of_rule` widens | `all_of_requires_every_value`, `any_of_requires_at_least_one` |
| 8 | `perm_invariant`, `dup_invariant` | no | `HashMap` grouping | none |
| 9 | `case_insensitive`, `validate_case_insensitive`, `check_entitlements_equiv`, `holds_case_insensitive` | no | `to_ascii_lowercase` in `new` and `check`, `eq_ignore_ascii_case` | `fqn_match_is_case_insensitive`, `action_match_is_case_insensitive`, `caller_constructed_mixed_case_attribute_still_matches`, `check_merges_actions_for_case_colliding_entitlement_keys` |
| 10 | `allow_iff_no_failures`, `failures_sound`, `rule_failures_sound` | 10c yes | How `EntitlementFailure` is built | `deny_surfaces_failures_for_each_unsatisfied_value`, `all_of_requires_every_value` |
