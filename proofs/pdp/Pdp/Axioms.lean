import Lean
import Pdp.Spec

/-!
# Axiom audit

Every theorem in `Pdp/Spec.lean` may depend only on Lean's standard axioms `propext`,
`Quot.sound` and `Classical.choice`. `#assert_standard_axioms` fails the build
otherwise: a `sorry` (`sorryAx`), a `native_decide` (`Lean.ofReduceBool`) or any new
`axiom` is rejected. `#print axioms` shows the result in the build log.
-/

open Lean Elab Command

/-- Fail unless each named declaration depends only on `propext`, `Quot.sound` and
`Classical.choice`. -/
elab "#assert_standard_axioms " ids:ident* : command => do
  let allowed := [``propext, ``Quot.sound, ``Classical.choice]
  for id in ids do
    let n ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo id
    let axs ← collectAxioms n
    let bad := axs.filter (fun a => !allowed.contains a)
    unless bad.isEmpty do
      throwErrorAt id m!"{n} depends on non-standard axioms: {bad.toList}"

open Pdp

#assert_standard_axioms
  validate_sound
  validate_complete
  unknown_denies
  unknown_failures
  empty_policy_denies
  check_error_iff
  check_invalidAction_iff
  check_invalidResource_iff
  wf_no_unspecified
  wf_unique_parent
  allow_iff_rules_pass
  hierarchy_dominance
  hierarchy_dominance_allow
  allow_mono
  no_widening_without_anyOf
  anyOf_widening_exists
  anyOf_widening
  perm_invariant
  dup_invariant
  validate_case_insensitive
  check_entitlements_equiv
  holds_case_insensitive
  case_insensitive
  allow_iff_no_failures
  failures_sound
  rule_failures_sound
  rule_failures_lack_action

#print axioms validate_sound
#print axioms validate_complete
#print axioms unknown_denies
#print axioms unknown_failures
#print axioms empty_policy_denies
#print axioms check_error_iff
#print axioms check_invalidAction_iff
#print axioms check_invalidResource_iff
#print axioms wf_no_unspecified
#print axioms wf_unique_parent
#print axioms allow_iff_rules_pass
#print axioms hierarchy_dominance
#print axioms hierarchy_dominance_allow
#print axioms allow_mono
#print axioms no_widening_without_anyOf
#print axioms anyOf_widening_exists
#print axioms anyOf_widening
#print axioms perm_invariant
#print axioms dup_invariant
#print axioms validate_case_insensitive
#print axioms check_entitlements_equiv
#print axioms holds_case_insensitive
#print axioms case_insensitive
#print axioms allow_iff_no_failures
#print axioms failures_sound
#print axioms rule_failures_sound
#print axioms rule_failures_lack_action
