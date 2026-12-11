import Pdp.Model

/-!
# Security properties of the Access PDP

The statements in this file are the specification. Each theorem assumes `WellFormed`
only where it is needed; dropping the hypothesis elsewhere makes the statement
stronger.
-/

namespace Pdp

variable {p : Policy} {E E' : Entitlements} {act act' : Action} {rs rs' : List Fqn}

/-! ## Spec-level rule semantics -/

/-- The documented rule semantics (doc comment on `AccessPdp::check`), stated with
indices and independently of `check`. `rs` are the normalized resource FQNs. A
definition is *referenced* when some resource value belongs to it; every rule passes
for an unreferenced definition.

* `allOf`: the entity holds the action on every referenced value.
* `anyOf`: on at least one referenced value.
* `hierarchy`: on some value whose index is ≤ every referenced value's index
  (index 0 is the highest). -/
def RulePasses (E : Entitlements) (act : String) (rs : List Fqn) (d : Attribute) : Prop :=
  match d.rule with
  | .allOf => ∀ v ∈ rs, v ∈ d.values → Holds E v act
  | .anyOf => (∃ v ∈ rs, v ∈ d.values) → ∃ v ∈ rs, v ∈ d.values ∧ Holds E v act
  | .hierarchy => (∃ v ∈ rs, v ∈ d.values) →
      ∃ (j : Nat) (w : Fqn), d.values[j]? = some w ∧ Holds E w act ∧
        ∀ v ∈ rs, ∀ k : Nat, d.values[k]? = some v → j ≤ k
  | .unspecified => ¬ ∃ v ∈ rs, v ∈ d.values

/-- Entitlements with every key and action name lowercased. -/
def normEntitlements (E : Entitlements) : Entitlements :=
  E.map fun (k, xs) => (asciiLower k, xs.map asciiLower)

/-! ## 0. `validate` is `AccessPdp::new` -/

/-- `validate` accepts only well-formed policies, and the policy it returns is the
normalized input. -/
theorem validate_sound {attrs : List Attribute} {p : Policy} (h : validate attrs = .ok p) :
    WellFormed p ∧ p = Policy.ofAttributes attrs := by
  sorry

/-- `validate` accepts every input whose normalization is well-formed. -/
theorem validate_complete {attrs : List Attribute}
    (h : WellFormed (Policy.ofAttributes attrs)) :
    validate attrs = .ok (Policy.ofAttributes attrs) := by
  sorry

/-! ## 1. Fail closed -/

/-- Any unknown resource FQN gives `Deny`. -/
theorem unknown_denies {r : Fqn} (ha : act.name ≠ "") (hr : r ∈ rs)
    (hu : ¬ Known p (asciiLower r)) :
    ∃ fs, check p E act rs = .ok (.deny fs) := by
  sorry

/-- When some resource FQN is unknown, the `Deny` lists only unknown FQNs (spec gap G1). -/
theorem unknown_failures {r : Fqn} {f : Failure} (hr : r ∈ rs)
    (hu : ¬ Known p (asciiLower r)) (hf : f ∈ failures (check p E act rs)) :
    ¬ Known p f.fqn := by
  sorry

/-- An empty policy denies every request that is not an input error. -/
theorem empty_policy_denies (ha : act.name ≠ "") (hr : rs ≠ []) :
    ∃ fs, check ⟨[]⟩ E act rs = .ok (.deny fs) := by
  sorry

/-! ## 2. Errors are exactly input errors -/

theorem check_error_iff :
    (∃ e, check p E act rs = .error e) ↔ (act.name = "" ∨ rs = []) := by
  sorry

/-- An empty action name is reported first (spec gap G5). -/
theorem check_invalidAction_iff :
    check p E act rs = .error .invalidAction ↔ act.name = "" := by
  sorry

theorem check_invalidResource_iff :
    check p E act rs = .error .invalidResource ↔ (act.name ≠ "" ∧ rs = []) := by
  sorry

/-! ## 3. Invariants behind `engine.rs`'s unreachable branches -/

/-- No definition of a well-formed policy has the `Unspecified` rule
(why `engine.rs:192` cannot run). -/
theorem wf_no_unspecified (hwf : WellFormed p) {d : Attribute} (hd : d ∈ p.defs) :
    d.rule ≠ .unspecified := by
  sorry

/-- Every known value FQN is a value of exactly one definition, and that definition is
its parent (why `engine.rs:276` cannot run). -/
theorem wf_unique_parent (hwf : WellFormed p) {v : Fqn} (hv : Known p v) :
    ∃ d ∈ p.defs, v ∈ d.values ∧ IsValueOf d.fqn v ∧
      ∀ d' ∈ p.defs, v ∈ d'.values → d' = d := by
  sorry

/-! ## 4. Rule characterization -/

/-- With every resource FQN known, `check` allows iff every definition passes its
documented rule. -/
theorem allow_iff_rules_pass (hwf : WellFormed p) (ha : act.name ≠ "") (hr : rs ≠ [])
    (hk : ∀ r ∈ rs, Known p (asciiLower r)) :
    check p E act rs = .ok .allow ↔ ∀ d ∈ p.defs, RulePasses E act.name (rs.map asciiLower) d := by
  sorry

/-! ## 5. Hierarchy dominance -/

/-- An entitlement on the value at index `i` of a hierarchy definition `d` makes `d`
pass for every resource whose `d`-values all have index ≥ `i`: `d` contributes no
failure. -/
theorem hierarchy_dominance (hwf : WellFormed p) {d : Attribute} {i : Nat} {w : Fqn}
    (hd : d ∈ p.defs) (hh : d.rule = .hierarchy) (hi : d.values[i]? = some w)
    (hw : Holds E w act.name)
    (hge : ∀ r ∈ rs, ∀ k, d.values[k]? = some (asciiLower r) → i ≤ k) :
    RulePasses E act.name (rs.map asciiLower) d ∧
      ∀ f ∈ failures (check p E act rs), f.fqn ∉ d.values := by
  sorry

/-- Corollary: if every resource value belongs to `d`, the request is allowed. -/
theorem hierarchy_dominance_allow (hwf : WellFormed p) {d : Attribute} {i : Nat} {w : Fqn}
    (hd : d ∈ p.defs) (hh : d.rule = .hierarchy) (hi : d.values[i]? = some w)
    (hw : Holds E w act.name) (ha : act.name ≠ "") (hr : rs ≠ [])
    (hall : ∀ r ∈ rs, asciiLower r ∈ d.values)
    (hge : ∀ r ∈ rs, ∀ k, d.values[k]? = some (asciiLower r) → i ≤ k) :
    check p E act rs = .ok .allow := by
  sorry

/-! ## 6. Entitlement monotonicity -/

/-- More entitlements (per normalized FQN, a superset of normalized actions) never turn
`Allow` into anything else. -/
theorem allow_mono (hsub : ∀ v x, Holds E v x → Holds E' v x)
    (h : check p E act rs = .ok .allow) :
    check p E' act rs = .ok .allow := by
  sorry

/-! ## 7. Resource tags -/

/-- Without `AnyOf` definitions, more resource tags never turn `Deny` into `Allow`:
if `rs` is denied, so is any `rs'` that contains every tag of `rs` (up to ASCII case). -/
theorem no_widening_without_anyOf {fs : List Failure}
    (hrules : ∀ d ∈ p.defs, d.rule = .allOf ∨ d.rule = .hierarchy)
    (hdeny : check p E act rs = .ok (.deny fs))
    (hsub : ∀ r ∈ rs, ∃ r' ∈ rs', asciiLower r' = asciiLower r) :
    check p E act rs' ≠ .ok .allow := by
  sorry

/-- `AnyOf` widens: there is a well-formed policy where adding a held tag turns `Deny`
into `Allow`. -/
theorem anyOf_widening_exists :
    ∃ (attrs : List Attribute) (p : Policy) (E : Entitlements) (act : Action)
      (rs : List Fqn) (r : Fqn) (fs : List Failure),
      validate attrs = .ok p ∧ Holds E (asciiLower r) act.name ∧
      check p E act rs = .ok (.deny fs) ∧ check p E act (r :: rs) = .ok .allow := by
  sorry

/-- In fact every well-formed policy with an `AnyOf` definition of two or more values
widens. -/
theorem anyOf_widening (hwf : WellFormed p) {d : Attribute} {v₁ v₂ : Fqn}
    (hd : d ∈ p.defs) (hany : d.rule = .anyOf) (h₁ : v₁ ∈ d.values) (h₂ : v₂ ∈ d.values)
    (hne : v₁ ≠ v₂) (ha : act.name ≠ "") :
    ∃ (E : Entitlements) (fs : List Failure), Holds E v₂ act.name ∧
      check p E act [v₁] = .ok (.deny fs) ∧ check p E act [v₂, v₁] = .ok .allow := by
  sorry

/-! ## 8. Order and duplicate independence -/

/-- Permuting the resource list preserves the result kind and the failure multiset. -/
theorem perm_invariant (h : rs.Perm rs') :
    kind (check p E act rs) = kind (check p E act rs') ∧
      (failures (check p E act rs)).Perm (failures (check p E act rs')) := by
  sorry

/-- The result kind depends only on the set of resource FQNs: repeats do not matter. -/
theorem dup_invariant (h : ∀ r, r ∈ rs ↔ r ∈ rs') :
    kind (check p E act rs) = kind (check p E act rs') := by
  sorry

/-! ## 9. Case insensitivity (ASCII) -/

/-- Construction depends on FQNs only through `asciiLower`. -/
theorem validate_case_insensitive {attrs attrs' : List Attribute}
    (h : attrs.map Attribute.normalize = attrs'.map Attribute.normalize) :
    validate attrs = validate attrs' := by
  sorry

/-- `check` depends on entitlements only through `Holds`, so the whole result, failures
included, is the same for entitlements that lowercase to the same entries (or merge to
the same per-FQN action sets). -/
theorem check_entitlements_equiv (h : ∀ v x, Holds E v x ↔ Holds E' v x) :
    check p E act rs = check p E' act rs := by
  sorry

theorem holds_case_insensitive (h : normEntitlements E = normEntitlements E') :
    ∀ v x, Holds E v x ↔ Holds E' v x := by
  sorry

/-- Result kind and failure FQNs depend on the policy's FQNs, the entitlements, the
resource FQNs and the action name only through `asciiLower`. Failure action names are
excluded: they keep the caller's spelling. -/
theorem case_insensitive {attrs attrs' : List Attribute} {p p' : Policy}
    (hp : validate attrs = .ok p) (hp' : validate attrs' = .ok p')
    (hattrs : attrs.map Attribute.normalize = attrs'.map Attribute.normalize)
    (hE : normEntitlements E = normEntitlements E')
    (hrs : rs.map asciiLower = rs'.map asciiLower)
    (hact : asciiLower act.name = asciiLower act'.name) :
    kind (check p E act rs) = kind (check p' E' act' rs') ∧
      (failures (check p E act rs)).map (·.fqn) = (failures (check p' E' act' rs')).map (·.fqn) := by
  sorry

/-! ## 10. Failure soundness -/

/-- `Allow` iff there are no failures; in particular `check` never returns `deny []`. -/
theorem allow_iff_no_failures {dec : Decision} (h : check p E act rs = .ok dec) :
    dec = .allow ↔ failures (.ok dec) = [] := by
  sorry

/-- Every failure names one of the normalized resource FQNs and the requested action,
spelled as the caller spelled it (spec gap G2). -/
theorem failures_sound {f : Failure} (hf : f ∈ failures (check p E act rs)) :
    f.fqn ∈ rs.map asciiLower ∧ f.action = act.name := by
  sorry

/-- With every resource FQN known, every failure is a value of a definition that fails
its documented rule. -/
theorem rule_failures_sound (hwf : WellFormed p) (hk : ∀ r ∈ rs, Known p (asciiLower r))
    {f : Failure} (hf : f ∈ failures (check p E act rs)) :
    ∃ d ∈ p.defs, f.fqn ∈ d.values ∧ ¬ RulePasses E act.name (rs.map asciiLower) d := by
  sorry

end Pdp
