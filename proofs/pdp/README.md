# Lean 4 model of the Access PDP

A Lean 4 model of `src/pdp/` (`AccessPdp::new` and `AccessPdp::check`), with:

- the PDP's security properties stated as theorems and proved;
- an executable oracle built from the same definitions;
- a Rust test that checks the production engine against the oracle on every PR.

This follows the Cedar approach: a Lean model, proofs, and random differential
testing against the production Rust. Nothing is extracted from Rust.

Every theorem is proved without `sorry`, without new axioms and without
`native_decide`. Each depends only on `propext`, `Quot.sound` and `Classical.choice`.

## Layout

| File | Contents |
|---|---|
| `Pdp/Ascii.lean` | `asciiLower`, Rust's `to_ascii_lowercase` (A–Z only), and its lemmas |
| `Pdp/Model.lean` | `Attribute`, `Policy`, `WellFormed`, `validate`, `Entitlements`, `Holds`, `check` |
| `Pdp/Examples.lean` | `#guard` cases that reproduce `src/pdp/tests.rs`, plus edge cases |
| `Pdp/Lemmas.lean` | Facts about the model used by the proofs |
| `Pdp/Spec.lean` | The theorems: the specification |
| `Pdp/Axioms.lean` | Fails the build unless every theorem uses only the standard axioms |
| `Oracle.lean` | `pdp-oracle`: JSON lines in, `validate` and `check`, JSON lines out |
| `scripts/check-axioms.sh` | Prints `#print axioms` for every theorem and checks it |

Core Lean only: no Mathlib, no Batteries. `Lean.Data.Json` is enough for the oracle.

## Build and run

```sh
brew install elan-init                 # once; lean-toolchain pins the Lean release
cd proofs/pdp
lake build --wfail                     # model, #guard examples, proofs, axiom audit, oracle
./scripts/check-axioms.sh              # #print axioms for every theorem
```

`--wfail` turns every warning into an error. That includes
`declaration uses 'sorry'`.

Differential test, from the repository root:

```sh
PDP_LEAN_ORACLE=$PWD/proofs/pdp/.lake/build/bin/pdp-oracle \
  cargo test --test pdp_lean_oracle -- --ignored --nocapture
```

- `PROPTEST_CASES` sets the number of cases per tier (default 10,000).
- Plain `cargo test` skips these tests, so it doesn't need Lean.
- CI runs all of this in the `lean` workflow (`.github/workflows/lean.yml`) on PRs
  that touch `proofs/`, `src/pdp/` or the test.

### Two tiers

| Test | Compares | A mismatch means |
|---|---|---|
| `decisions_match_lean_oracle` | Construction accepted or rejected, result kind (`allow`, `deny`, `error`), error kind | The Rust and the proved model disagree on a security decision |
| `diagnostics_match_lean_oracle` | Sorted failure lists, when the decisions agree | The `Deny` payload differs |

Each tier is a separate proptest run. That way a diagnostic difference is never
shrunk into, or reported as, a wrong decision.

### Replaying a failing case

On a mismatch the test prints the shrunk case as one JSON line. To replay it:

```sh
# Through both sides:
PDP_LEAN_CASE='<line>' PDP_LEAN_ORACLE=$PWD/proofs/pdp/.lake/build/bin/pdp-oracle \
  cargo test --test pdp_lean_oracle replay_case -- --ignored --nocapture

# Through the oracle alone:
echo '<line>' | proofs/pdp/.lake/build/bin/pdp-oracle
```

The input and output formats are documented at the top of `Oracle.lean`.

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
  never by building a map. The rule functions take a `held : Fqn → Bool` argument, so
  this is visible in their types.
- **Hierarchy as a scan.** The definition's values are walked from the highest. The
  first value that is held or referenced decides the rule. The Rust computes a
  minimum index and then searches the entitlements. Theorem 4 states the rule with
  indices, so proving it shows the two formulations agree.
- **No unreachable branches.** `Unspecified` and "value not in its definition" cannot
  happen in a well-formed policy. Theorem 3 proves this instead of modelling the
  branches.

## Theorems

All theorems are in `Pdp/Spec.lean` and all are proved. **WF** marks the theorems
that assume `WellFormed p`. The others hold for every policy.

| # | Lean name | WF | Rust behaviour | Tests in `src/pdp/tests.rs` |
|---|---|---|---|---|
| 0 | `validate_sound`, `validate_complete` | n/a | `AccessPdp::new`, `validate_attribute` | `rejects_construction_with_unspecified_rule`, `validator_*` |
| 1 | `unknown_denies`, `unknown_failures`, `empty_policy_denies` | no | `engine.rs` unknown-FQN short-circuit | `unknown_attribute_value_denies`, `empty_policy_denies_everything` |
| 2 | `check_error_iff`, `check_invalidAction_iff`, `check_invalidResource_iff` | no | Input checks at the top of `check` | `check_requires_action_name`, `check_requires_resource_fqn` |
| 3 | `wf_no_unspecified`, `wf_unique_parent` | yes | Why the `Unspecified` arm and the hierarchy "value not in definition" branch cannot run | `validator_rejects_duplicate_definitions_and_values` |
| 4 | `allow_iff_rules_pass` | yes¹ | `all_of_rule`, `any_of_rule`, `hierarchy_rule` | `hierarchy_*`, `all_of_requires_every_value`, `any_of_requires_at_least_one`, `combined_rules_all_must_pass`, `cross_namespace_resources_evaluate_independently` |
| 5 | `hierarchy_dominance`, `hierarchy_dominance_allow` | yes | `hierarchy_rule` | `hierarchy_grants_when_entitled_to_higher_value`, `hierarchy_with_multiple_resource_values_uses_highest` |
| 6 | `allow_mono` | no | `value_has_action` over the merged entitlements | `check_merges_actions_for_case_colliding_entitlement_keys` |
| 7 | `no_widening_without_anyOf`, `anyOf_widening_exists`, `anyOf_widening` | 7a no; 7b yes | `all_of_rule` and `hierarchy_rule` narrow; `any_of_rule` widens | `all_of_requires_every_value`, `any_of_requires_at_least_one` |
| 8 | `perm_invariant`, `dup_invariant` | no | `HashMap` grouping | none |
| 9 | `case_insensitive`, `validate_case_insensitive`, `check_entitlements_equiv`, `holds_case_insensitive` | no | `to_ascii_lowercase` in `new` and `check`, `eq_ignore_ascii_case` | `fqn_match_is_case_insensitive`, `action_match_is_case_insensitive`, `caller_constructed_mixed_case_attribute_still_matches`, `check_merges_actions_for_case_colliding_entitlement_keys` |
| 10 | `allow_iff_no_failures`, `failures_sound`, `rule_failures_sound`¹, `rule_failures_lack_action` | 10c, 10d yes | How `EntitlementFailure` is built | `deny_surfaces_failures_for_each_unsatisfied_value`, `all_of_requires_every_value`, `hierarchy_failure_lists_only_values_lacking_action` |

¹ The proof does not use the `WellFormed` hypothesis. The approved statement keeps
it as `_hwf`.

## Spec gaps

These are behaviours of the Rust that no doc comment stated when the model was
written. Each one is now pinned by a theorem or a `#guard`.

| ID | Behaviour | Go reference | Resolution | Pinned by |
|---|---|---|---|---|
| G1 | An unknown resource FQN short-circuits. The `Deny` lists exactly the unknown FQNs, lowercased, and no rule failures. | Denies with no failure entries | Adopted; now in the `check` doc | `unknown_failures`, `#guard` |
| G2 | `EntitlementFailure.action_name` is the caller's spelling. `attribute_value_fqn` is lowercased. | Same, but no lowercasing | Adopted | `failures_sound` |
| G3 | A failing `Hierarchy` listed every referenced value, including values the entity holds. | Lists only the values lacking the action | **Rust changed to match Go**, with regression test `hierarchy_failure_lists_only_values_lacking_action` | `rule_failures_lack_action`, `#guard` |
| G4 | Failure order follows `HashMap` iteration. | Map order | Adopted as unordered (now in the `check` doc). The model's order is policy order, then request order. The oracle sorts. | `perm_invariant` |
| G5 | With an empty action **and** an empty resource list, the error is `InvalidAction`. | Not applicable | Adopted; now in the `check` doc | `check_invalidAction_iff` |
| G6 | Repeated resource FQNs repeat their failures. The failure list is a multiset. | Same | Adopted | `perm_invariant`, `dup_invariant` |
| G7 | The validation rules were not in `AccessPdp::new`'s doc. | Validated server-side | Adopted; now in the `new` doc | `validate_sound`, `validate_complete` |
| G8 | The `check` doc said unspecified rules "produce an error". `new` rejects them, so `check` never returns `PdpError::UnspecifiedRule`. | Errors at evaluation | Doc fixed | `wf_no_unspecified`, `check_error_iff` |
| G9 | Entitlement keys that collide under ASCII case are merged. | Keys are case-sensitive | Adopted | `check_entitlements_equiv`, `holds_case_insensitive` |
| G10 | The docs said "case-insensitive" without saying ASCII. | `strings.EqualFold` | Adopted: ASCII; docs fixed | `case_insensitive` |
| G11 | `identifier.rs` lowercases with Unicode `to_lowercase()`, but the PDP folds only ASCII. | Not applicable | Out of scope; filed as #139 | Differential test alphabet |

## Known differences from the Go reference

These are deliberate. The model follows the Rust in each.

- **FQN case.** Go matches FQNs case-sensitively. Rust lowercases them (ASCII).
- **Action matching.** Go matches actions through `isRequestedActionMatch`, which is
  aware of namespaces. Rust matches by name only, ASCII case-insensitive.
- **Unknown values under `Hierarchy`.** Go ignores a resource value that isn't in the
  definition. Rust fails closed. With a well-formed policy this can't happen
  (`wf_unique_parent`).
- **`Unspecified` rule.** Go returns an error at evaluation time. Rust rejects the
  definition at construction.
