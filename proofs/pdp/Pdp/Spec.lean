import Pdp.Model
import Pdp.Lemmas

/-!
# Security properties of the Access PDP

The statements in this file are the specification. Theorems that do not assume
`WellFormed` hold for every policy, which makes them stronger. `allow_iff_rules_pass`
and `rule_failures_sound` keep the approved `WellFormed` hypothesis (as `_hwf`) although
their proofs do not use it.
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


/-! ## Proof support

Bridging lemmas between `check` and the spec-level definitions above. -/

section Support

/-- `check`'s rule decider agrees with the documented semantics, for every rule. -/
theorem rulePasses_iff {E : Entitlements} {act : String} {rs : List Fqn} {d : Attribute} :
    rulePasses (fun v => holds E v act) d (refsOf d rs) = true ↔ RulePasses E act rs d := by
  cases hr : d.rule <;> simp only [rulePasses, RulePasses, hr]
  · exact isEmpty_refsOf_iff _ _
  · simp only [all_refsOf_iff, holds_iff]
  · simp only [anyOf_refsOf_iff, holds_iff]
  · simp only [hierarchyPass_refsOf_iff, holds_iff]

theorem RulePasses_mono {E E' : Entitlements} {act : String} {rs : List Fqn} {d : Attribute}
    (hsub : ∀ v x, Holds E v x → Holds E' v x) (h : RulePasses E act rs d) :
    RulePasses E' act rs d := by
  cases hr : d.rule <;> simp only [RulePasses, hr] at h ⊢
  · exact h
  · exact fun v hv hvd => hsub _ _ (h v hv hvd)
  · intro hex
    obtain ⟨v, hv, hvd, hh⟩ := h hex
    exact ⟨v, hv, hvd, hsub _ _ hh⟩
  · intro hex
    obtain ⟨j, w, hj, hw, hmin⟩ := h hex
    exact ⟨j, w, hj, hsub _ _ hw, hmin⟩

/-- `AllOf` and `Hierarchy` only get harder to pass as a resource carries more values. -/
theorem RulePasses_antitone {E : Entitlements} {act : String} {rs rs' : List Fqn}
    {d : Attribute} (hrule : d.rule = .allOf ∨ d.rule = .hierarchy)
    (hsub : ∀ v ∈ rs, v ∈ rs') (h : RulePasses E act rs' d) : RulePasses E act rs d := by
  rcases hrule with hr | hr <;> simp only [RulePasses, hr] at h ⊢
  · exact fun v hv hvd => h v (hsub v hv) hvd
  · rintro ⟨v, hv, hvd⟩
    obtain ⟨j, w, hj, hw, hmin⟩ := h ⟨v, hsub v hv, hvd⟩
    exact ⟨j, w, hj, hw, fun u hu k hk => hmin u (hsub u hu) k hk⟩

/-- Every rule passes for a definition the resource does not reference. -/
theorem RulePasses_of_unreferenced {E : Entitlements} {act : String} {rs : List Fqn}
    {d : Attribute} (h : ∀ v ∈ rs, v ∉ d.values) : RulePasses E act rs d := by
  have hn : ¬ ∃ v ∈ rs, v ∈ d.values := fun ⟨v, hv, hvd⟩ => h v hv hvd
  cases hr : d.rule <;> simp only [RulePasses, hr]
  · exact hn
  · exact fun v hv hvd => absurd hvd (h v hv)
  · exact fun hex => absurd hex hn
  · exact fun hex => absurd hex hn

/-- The `held` predicate `check` passes to `evaluate`. -/
abbrev heldBy (E : Entitlements) (act : String) : Fqn → Bool := fun v => holds E v act

theorem check_eq_ok_iff {dec : Decision} :
    check p E act rs = .ok dec ↔
      act.name ≠ "" ∧ rs ≠ [] ∧ evaluate p (heldBy E act.name) act.name (rs.map asciiLower) = dec := by
  unfold check
  by_cases ha : act.name = "" <;> by_cases hr : rs = [] <;> simp [ha, hr]

theorem check_of_ne (ha : act.name ≠ "") (hr : rs ≠ []) :
    check p E act rs = .ok (evaluate p (heldBy E act.name) act.name (rs.map asciiLower)) :=
  check_eq_ok_iff.mpr ⟨ha, hr, rfl⟩

theorem mem_failures_check {f : Failure} :
    f ∈ failures (check p E act rs) ↔ act.name ≠ "" ∧ rs ≠ [] ∧
      f ∈ failures (.ok (evaluate p (heldBy E act.name) act.name (rs.map asciiLower))) := by
  unfold check
  by_cases ha : act.name = "" <;> by_cases hr : rs = [] <;> simp [ha, hr, failures]

theorem mem_map_asciiLower {r : Fqn} (hr : r ∈ rs) : asciiLower r ∈ rs.map asciiLower :=
  List.mem_map_of_mem hr

theorem holds_iff_norm {E : Entitlements} {v x : String} :
    Holds E v x ↔ ∃ k xs, (k, xs) ∈ normEntitlements E ∧ k = v ∧ asciiLower x ∈ xs := by
  unfold Holds normEntitlements
  simp only [List.mem_map, Prod.mk.injEq, Prod.exists]
  constructor
  · rintro ⟨k, xs, hk, rfl, y, hy, hyx⟩
    exact ⟨asciiLower k, xs.map asciiLower, ⟨k, xs, hk, rfl, rfl⟩, rfl, hyx ▸ List.mem_map_of_mem hy⟩
  · rintro ⟨_, _, ⟨k, xs, hk, rfl, rfl⟩, rfl, hx⟩
    obtain ⟨y, hy, hyx⟩ := List.mem_map.mp hx
    exact ⟨k, xs, hk, rfl, y, hy, hyx⟩

end Support

/-! ## 0. `validate` is `AccessPdp::new` -/

/-- `validate` accepts only well-formed policies, and the policy it returns is the
normalized input. -/
theorem validate_sound {attrs : List Attribute} {p : Policy} (h : validate attrs = .ok p) :
    WellFormed p ∧ p = Policy.ofAttributes attrs := by
  unfold validate at h
  simp only at h
  split at h
  · simp at h
  · rename_i hnone
    split at h
    · simp at h
    · rename_i hd
      split at h
      · simp at h
      · rename_i hv
        injection h with h
        subst h
        simp only [Bool.not_eq_true', decide_eq_false_iff_not, Decidable.not_not] at hd hv
        rw [List.findSome?_eq_none_iff] at hnone
        refine ⟨⟨?_, ?_, ?_, ?_, hd, hv⟩, rfl⟩
        · intro d hd'
          obtain ⟨a, _, rfl⟩ := List.mem_map.mp hd'
          refine ⟨asciiLower_idem _, fun v hv' => ?_⟩
          obtain ⟨w, _, rfl⟩ := List.mem_map.mp hv'
          exact asciiLower_idem _
        · exact fun d hd' => (defViolation_eq_none_iff.mp (hnone d hd')).1
        · exact fun d hd' => (defViolation_eq_none_iff.mp (hnone d hd')).2.1
        · exact fun d hd' => (defViolation_eq_none_iff.mp (hnone d hd')).2.2

/-- `validate` accepts every input whose normalization is well-formed. -/
theorem validate_complete {attrs : List Attribute}
    (h : WellFormed (Policy.ofAttributes attrs)) :
    validate attrs = .ok (Policy.ofAttributes attrs) := by
  have hnone : (Policy.ofAttributes attrs).defs.findSome? defViolation = none :=
    List.findSome?_eq_none_iff.mpr fun d hd =>
      defViolation_eq_none_iff.mpr ⟨h.fqn_nonempty d hd, h.value_child d hd, h.rule_specified d hd⟩
  unfold validate
  simp only [hnone, h.defs_nodup, h.values_nodup, decide_true, Bool.not_true, Bool.false_eq_true,
    ↓reduceIte]

/-! ## 1. Fail closed -/

/-- Any unknown resource FQN gives `Deny`. -/
theorem unknown_denies {r : Fqn} (ha : act.name ≠ "") (hr : r ∈ rs)
    (hu : ¬ Known p (asciiLower r)) :
    ∃ fs, check p E act rs = .ok (.deny fs) := by
  have hr' : rs ≠ [] := List.ne_nil_of_mem hr
  rw [check_of_ne ha hr']
  cases he : evaluate p (heldBy E act.name) act.name (rs.map asciiLower) with
  | allow => exact absurd ((evaluate_eq_allow_iff.mp he).1 _ (mem_map_asciiLower hr)) hu
  | deny fs => exact ⟨fs, rfl⟩

/-- When some resource FQN is unknown, the `Deny` lists only unknown FQNs (spec gap G1). -/
theorem unknown_failures {r : Fqn} {f : Failure} (hr : r ∈ rs)
    (hu : ¬ Known p (asciiLower r)) (hf : f ∈ failures (check p E act rs)) :
    ¬ Known p f.fqn := by
  obtain ⟨_, _, hf⟩ := mem_failures_check.mp hf
  rcases (mem_failures_evaluate.mp hf).2 with ⟨_, _, hk⟩ | ⟨hall, _⟩
  · exact hk
  · exact absurd (hall _ (mem_map_asciiLower hr)) hu

/-- An empty policy denies every request that is not an input error. -/
theorem empty_policy_denies (ha : act.name ≠ "") (hr : rs ≠ []) :
    ∃ fs, check ⟨[]⟩ E act rs = .ok (.deny fs) := by
  obtain ⟨r, hr'⟩ := List.exists_mem_of_ne_nil rs hr
  exact unknown_denies ha hr' fun ⟨_, hd, _⟩ => List.not_mem_nil hd

/-! ## 2. Errors are exactly input errors -/

theorem check_error_iff :
    (∃ e, check p E act rs = .error e) ↔ (act.name = "" ∨ rs = []) := by
  unfold check
  by_cases ha : act.name = "" <;> by_cases hr : rs = [] <;> simp [ha, hr]

/-- An empty action name is reported first (spec gap G5). -/
theorem check_invalidAction_iff :
    check p E act rs = .error .invalidAction ↔ act.name = "" := by
  unfold check
  by_cases ha : act.name = "" <;> by_cases hr : rs = [] <;> simp [ha, hr]

theorem check_invalidResource_iff :
    check p E act rs = .error .invalidResource ↔ (act.name ≠ "" ∧ rs = []) := by
  unfold check
  by_cases ha : act.name = "" <;> by_cases hr : rs = [] <;> simp [ha, hr]

/-! ## 3. Invariants behind `engine.rs`'s unreachable branches -/

/-- No definition of a well-formed policy has the `Unspecified` rule
(why the `AttributeRule::Unspecified` arm in `AccessPdp::check` cannot run). -/
theorem wf_no_unspecified (hwf : WellFormed p) {d : Attribute} (hd : d ∈ p.defs) :
    d.rule ≠ .unspecified := by
  exact hwf.rule_specified d hd

/-- Every known value FQN is a value of exactly one definition, and that definition is
its parent (why the "value not in the definition" branch of `hierarchy_rule` cannot
run). -/
theorem wf_unique_parent (hwf : WellFormed p) {v : Fqn} (hv : Known p v) :
    ∃ d ∈ p.defs, v ∈ d.values ∧ IsValueOf d.fqn v ∧
      ∀ d' ∈ p.defs, v ∈ d'.values → d' = d := by
  obtain ⟨d, hd, hvd⟩ := hv
  exact ⟨d, hd, hvd, hwf.value_child d hd v hvd,
    fun d' hd' hvd' => hwf.parent_unique hd hd' hvd hvd'⟩

/-! ## 4. Rule characterization -/

/-- With every resource FQN known, `check` allows iff every definition passes its
documented rule. -/
theorem allow_iff_rules_pass (_hwf : WellFormed p) (ha : act.name ≠ "") (hr : rs ≠ [])
    (hk : ∀ r ∈ rs, Known p (asciiLower r)) :
    check p E act rs = .ok .allow ↔ ∀ d ∈ p.defs, RulePasses E act.name (rs.map asciiLower) d := by
  rw [check_of_ne ha hr, Except.ok.injEq, evaluate_eq_allow_iff]
  constructor
  · rintro ⟨_, h⟩ d hd
    exact rulePasses_iff.mp (h d hd)
  · intro h
    refine ⟨fun r hr' => ?_, fun d hd => rulePasses_iff.mpr (h d hd)⟩
    obtain ⟨r₀, hr₀, rfl⟩ := List.mem_map.mp hr'
    exact hk r₀ hr₀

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
  have hpass : RulePasses E act.name (rs.map asciiLower) d := by
    simp only [RulePasses, hh]
    intro _
    refine ⟨i, w, hi, hw, fun v hv k hk => ?_⟩
    obtain ⟨r, hr, rfl⟩ := List.mem_map.mp hv
    exact hge r hr k hk
  refine ⟨hpass, fun f hf hfd => ?_⟩
  obtain ⟨_, _, hf⟩ := mem_failures_check.mp hf
  rcases (mem_failures_evaluate.mp hf).2 with ⟨_, _, hk⟩ | ⟨_, d', hd', hf'⟩
  · exact hk ⟨d, hd, hfd⟩
  · have hd'v := (mem_refsOf.mp (mem_defFailures hf').1).2
    have e := hwf.parent_unique hd hd' hfd hd'v
    subst e
    have hnil := defFailures_eq_nil_iff.mpr (rulePasses_iff.mpr hpass)
    rw [hnil] at hf'
    exact List.not_mem_nil hf'

/-- Corollary: if every resource value belongs to `d`, the request is allowed. -/
theorem hierarchy_dominance_allow (hwf : WellFormed p) {d : Attribute} {i : Nat} {w : Fqn}
    (hd : d ∈ p.defs) (hh : d.rule = .hierarchy) (hi : d.values[i]? = some w)
    (hw : Holds E w act.name) (ha : act.name ≠ "") (hr : rs ≠ [])
    (hall : ∀ r ∈ rs, asciiLower r ∈ d.values)
    (hge : ∀ r ∈ rs, ∀ k, d.values[k]? = some (asciiLower r) → i ≤ k) :
    check p E act rs = .ok .allow := by
  have hpass := (hierarchy_dominance hwf hd hh hi hw hge).1
  refine (allow_iff_rules_pass hwf ha hr fun r hr' => ⟨d, hd, hall r hr'⟩).mpr fun d' hd' => ?_
  by_cases e : d' = d
  · exact e ▸ hpass
  · apply RulePasses_of_unreferenced
    intro v hv hvd'
    obtain ⟨r, hr', rfl⟩ := List.mem_map.mp hv
    exact e (hwf.parent_unique hd hd' (hall r hr') hvd')

/-! ## 6. Entitlement monotonicity -/

/-- More entitlements (per normalized FQN, a superset of normalized actions) never turn
`Allow` into anything else. -/
theorem allow_mono (hsub : ∀ v x, Holds E v x → Holds E' v x)
    (h : check p E act rs = .ok .allow) :
    check p E' act rs = .ok .allow := by
  obtain ⟨ha, hr, he⟩ := check_eq_ok_iff.mp h
  obtain ⟨hk, hd⟩ := evaluate_eq_allow_iff.mp he
  refine check_eq_ok_iff.mpr ⟨ha, hr, evaluate_eq_allow_iff.mpr ⟨hk, fun d hd' => ?_⟩⟩
  exact rulePasses_iff.mpr (RulePasses_mono hsub (rulePasses_iff.mp (hd d hd')))

/-! ## 7. Resource tags -/

/-- Without `AnyOf` definitions, more resource tags never turn `Deny` into `Allow`:
if `rs` is denied, so is any `rs'` that contains every tag of `rs` (up to ASCII case). -/
theorem no_widening_without_anyOf {fs : List Failure}
    (hrules : ∀ d ∈ p.defs, d.rule = .allOf ∨ d.rule = .hierarchy)
    (hdeny : check p E act rs = .ok (.deny fs))
    (hsub : ∀ r ∈ rs, ∃ r' ∈ rs', asciiLower r' = asciiLower r) :
    check p E act rs' ≠ .ok .allow := by
  intro hallow
  obtain ⟨ha, hr, he⟩ := check_eq_ok_iff.mp hdeny
  obtain ⟨_, _, he'⟩ := check_eq_ok_iff.mp hallow
  obtain ⟨hk', hd'⟩ := evaluate_eq_allow_iff.mp he'
  have hsub' : ∀ v ∈ rs.map asciiLower, v ∈ rs'.map asciiLower := by
    intro v hv
    obtain ⟨r, hr', rfl⟩ := List.mem_map.mp hv
    obtain ⟨r', hr'', heq⟩ := hsub r hr'
    exact heq ▸ mem_map_asciiLower hr''
  have hallow' : evaluate p (heldBy E act.name) act.name (rs.map asciiLower) = .allow :=
    evaluate_eq_allow_iff.mpr ⟨fun v hv => hk' v (hsub' v hv), fun d hd =>
      rulePasses_iff.mpr (RulePasses_antitone (hrules d hd) hsub' (rulePasses_iff.mp (hd' d hd)))⟩
  rw [hallow'] at he
  cases he

/-- `AnyOf` widens: there is a well-formed policy where adding a held tag turns `Deny`
into `Allow`. -/
theorem anyOf_widening_exists :
    ∃ (attrs : List Attribute) (p : Policy) (E : Entitlements) (act : Action)
      (rs : List Fqn) (r : Fqn) (fs : List Failure),
      validate attrs = .ok p ∧ Holds E (asciiLower r) act.name ∧
      check p E act rs = .ok (.deny fs) ∧ check p E act (r :: rs) = .ok .allow := by
  refine ⟨[⟨"a", .anyOf, ["a/value/x", "a/value/y"]⟩], ⟨[⟨"a", .anyOf, ["a/value/x", "a/value/y"]⟩]⟩,
    [("a/value/y", ["r"])], ⟨"r"⟩, ["a/value/x"], "a/value/y", [⟨"a/value/x", "r"⟩],
    by rfl, holds_iff.mp (by decide), by rfl, by rfl⟩

/-- In fact every well-formed policy with an `AnyOf` definition of two or more values
widens. -/
theorem anyOf_widening (hwf : WellFormed p) {d : Attribute} {v₁ v₂ : Fqn}
    (hd : d ∈ p.defs) (hany : d.rule = .anyOf) (h₁ : v₁ ∈ d.values) (h₂ : v₂ ∈ d.values)
    (hne : v₁ ≠ v₂) (ha : act.name ≠ "") :
    ∃ (E : Entitlements) (fs : List Failure), Holds E v₂ act.name ∧
      check p E act [v₁] = .ok (.deny fs) ∧ check p E act [v₂, v₁] = .ok .allow := by
  have hnorm₁ : asciiLower v₁ = v₁ := (hwf.normalized d hd).2 v₁ h₁
  have hnorm₂ : asciiLower v₂ = v₂ := (hwf.normalized d hd).2 v₂ h₂
  have hheld : ∀ v, Holds [(v₂, [act.name])] v act.name ↔ v = v₂ := by
    intro v
    simp only [Holds, List.mem_singleton, Prod.mk.injEq]
    constructor
    · rintro ⟨k, xs, ⟨hk1, _⟩, hk, _⟩
      rw [hk1, hnorm₂] at hk
      exact hk.symm
    · intro hv
      rw [hv]
      exact ⟨v₂, [act.name], ⟨rfl, rfl⟩, hnorm₂, act.name, by simp, rfl⟩
  have hother : ∀ d' ∈ p.defs, d' ≠ d → v₁ ∉ d'.values ∧ v₂ ∉ d'.values := fun d' hd' hne' =>
    ⟨fun hv => hne' (hwf.parent_unique hd hd' h₁ hv),
      fun hv => hne' (hwf.parent_unique hd hd' h₂ hv)⟩
  have hk₁ : ∀ r ∈ [v₁], Known p (asciiLower r) := by
    intro r hr
    rw [List.mem_singleton] at hr
    rw [hr, hnorm₁]
    exact ⟨d, hd, h₁⟩
  have hk₂₁ : ∀ r ∈ [v₂, v₁], Known p (asciiLower r) := by
    intro r hr
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hr
    rcases hr with hr | hr <;> rw [hr]
    · rw [hnorm₂]; exact ⟨d, hd, h₂⟩
    · rw [hnorm₁]; exact ⟨d, hd, h₁⟩
  have hdeny : check p [(v₂, [act.name])] act [v₁] ≠ .ok .allow := by
    intro hc
    have hall := (allow_iff_rules_pass (E := [(v₂, [act.name])]) hwf ha
      (List.cons_ne_nil _ _) hk₁).mp hc d hd
    simp only [RulePasses, hany, List.map_cons, List.map_nil, hnorm₁, List.mem_singleton] at hall
    obtain ⟨v, hv, _, hvh⟩ := hall ⟨v₁, rfl, h₁⟩
    rw [hv] at hvh
    exact hne ((hheld _).mp hvh)
  obtain ⟨fs, hfs⟩ : ∃ fs, check p [(v₂, [act.name])] act [v₁] = .ok (.deny fs) := by
    rw [check_of_ne ha (List.cons_ne_nil _ _)] at hdeny ⊢
    revert hdeny
    cases evaluate p (heldBy [(v₂, [act.name])] act.name) act.name (List.map asciiLower [v₁]) with
    | allow => intro h; exact absurd rfl h
    | deny fs => intro _; exact ⟨fs, rfl⟩
  refine ⟨[(v₂, [act.name])], fs, (hheld v₂).mpr rfl, hfs, ?_⟩
  refine (allow_iff_rules_pass (E := [(v₂, [act.name])]) hwf ha
    (List.cons_ne_nil _ _) hk₂₁).mpr ?_
  intro d' hd'
  by_cases e : d' = d
  · rw [e]
    simp only [RulePasses, hany, List.map_cons, List.map_nil, hnorm₁, hnorm₂]
    exact fun _ => ⟨v₂, by simp, h₂, (hheld v₂).mpr rfl⟩
  · apply RulePasses_of_unreferenced
    obtain ⟨n₁, n₂⟩ := hother d' hd' e
    intro v hv
    simp only [List.map_cons, List.map_nil, hnorm₁, hnorm₂, List.mem_cons, List.not_mem_nil,
      or_false] at hv
    rcases hv with hv | hv <;> rw [hv]
    · exact n₂
    · exact n₁

/-! ## 8. Order and duplicate independence -/

/-- Permuting the resource list preserves the result kind and the failure multiset. -/
theorem perm_invariant (h : rs.Perm rs') :
    kind (check p E act rs) = kind (check p E act rs') ∧
      (failures (check p E act rs)).Perm (failures (check p E act rs')) := by
  have hnil : rs = [] ↔ rs' = [] := perm_eq_nil_iff h
  by_cases ha : act.name = ""
  · simp [check, ha, kind, failures]
  · by_cases hr : rs = []
    · have hr' := hnil.mp hr
      simp [check, ha, hr, hr', kind, failures]
    · rw [check_of_ne ha hr, check_of_ne ha (mt hnil.mpr hr)]
      exact evaluate_perm (h.map _)

/-- The result kind depends only on the set of resource FQNs: repeats do not matter. -/
theorem dup_invariant (h : ∀ r, r ∈ rs ↔ r ∈ rs') :
    kind (check p E act rs) = kind (check p E act rs') := by
  have hnil : rs = [] ↔ rs' = [] := by
    constructor <;> intro e <;> rw [List.eq_nil_iff_forall_not_mem] at e ⊢ <;> intro r hr
    · exact e r ((h r).mpr hr)
    · exact e r ((h r).mp hr)
  by_cases ha : act.name = ""
  · simp [check, ha, kind]
  · by_cases hr : rs = []
    · have hr' := hnil.mp hr
      simp [check, ha, hr, hr', kind]
    · rw [check_of_ne ha hr, check_of_ne ha (mt hnil.mpr hr), kind_ok_eq_iff,
        evaluate_eq_allow_iff, evaluate_eq_allow_iff]
      have hm : ∀ v, v ∈ rs.map asciiLower ↔ v ∈ rs'.map asciiLower := by
        intro v
        simp only [List.mem_map]
        exact ⟨fun ⟨r, hr, e⟩ => ⟨r, (h r).mp hr, e⟩, fun ⟨r, hr, e⟩ => ⟨r, (h r).mpr hr, e⟩⟩
      simp only [hm, rulePasses_refsOf_congr _ _ hm]

/-! ## 9. Case insensitivity (ASCII) -/

/-- Construction depends on FQNs only through `asciiLower`. -/
theorem validate_case_insensitive {attrs attrs' : List Attribute}
    (h : attrs.map Attribute.normalize = attrs'.map Attribute.normalize) :
    validate attrs = validate attrs' := by
  unfold validate Policy.ofAttributes
  rw [h]

/-- `check` depends on entitlements only through `Holds`, so the whole result, failures
included, is the same for entitlements that lowercase to the same entries (or merge to
the same per-FQN action sets). -/
theorem check_entitlements_equiv (h : ∀ v x, Holds E v x ↔ Holds E' v x) :
    check p E act rs = check p E' act rs := by
  have hh : (fun v => holds E v act.name) = (fun v => holds E' v act.name) := by
    funext v
    exact Bool.eq_iff_iff.mpr (holds_iff.trans ((h v _).trans holds_iff.symm))
  unfold check
  rw [hh]

theorem holds_case_insensitive (h : normEntitlements E = normEntitlements E') :
    ∀ v x, Holds E v x ↔ Holds E' v x := by
  intro v x
  rw [holds_iff_norm, holds_iff_norm, h]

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
  have hpp : p = p' := by
    have := validate_case_insensitive hattrs
    rw [hp, hp'] at this
    injection this
  subst hpp
  rw [← check_entitlements_equiv (holds_case_insensitive hE)]
  have hname : act.name = "" ↔ act'.name = "" := by
    rw [← asciiLower_eq_empty_iff, hact, asciiLower_eq_empty_iff]
  have hnil : rs = [] ↔ rs' = [] := by
    rw [← List.map_eq_nil_iff (f := asciiLower), hrs, List.map_eq_nil_iff]
  have hheld : heldBy E act.name = heldBy E act'.name := by
    funext v
    simp only [heldBy, holds, hact]
  by_cases ha : act.name = ""
  · have ha' := hname.mp ha
    simp [check, ha, ha', kind, failures]
  · have ha' := mt hname.mpr ha
    by_cases hr : rs = []
    · have hr' := hnil.mp hr
      simp [check, ha, ha', hr, hr', kind, failures]
    · rw [check_of_ne ha hr, check_of_ne ha' (mt hnil.mpr hr), hrs, hheld]
      exact evaluate_actName _

/-! ## 10. Failure soundness -/

/-- `Allow` iff there are no failures; in particular `check` never returns `deny []`. -/
theorem allow_iff_no_failures {dec : Decision} (h : check p E act rs = .ok dec) :
    dec = .allow ↔ failures (.ok dec) = [] := by
  obtain ⟨_, _, he⟩ := check_eq_ok_iff.mp h
  constructor
  · rintro rfl; rfl
  · intro hf
    cases dec with
    | allow => rfl
    | deny fs =>
      simp only [failures] at hf
      subst hf
      exact absurd he evaluate_ne_deny_nil

/-- Every failure names one of the normalized resource FQNs and the requested action,
spelled as the caller spelled it (spec gap G2). -/
theorem failures_sound {f : Failure} (hf : f ∈ failures (check p E act rs)) :
    f.fqn ∈ rs.map asciiLower ∧ f.action = act.name := by
  obtain ⟨_, _, hf⟩ := mem_failures_check.mp hf
  obtain ⟨hact, hcase⟩ := mem_failures_evaluate.mp hf
  refine ⟨?_, hact⟩
  rcases hcase with ⟨_, hv, _⟩ | ⟨_, d, _, hd⟩
  · exact hv
  · exact (mem_refsOf.mp (mem_defFailures hd).1).1

/-- With every resource FQN known, every failure is a value of a definition that fails
its documented rule. -/
theorem rule_failures_sound (_hwf : WellFormed p) (hk : ∀ r ∈ rs, Known p (asciiLower r))
    {f : Failure} (hf : f ∈ failures (check p E act rs)) :
    ∃ d ∈ p.defs, f.fqn ∈ d.values ∧ ¬ RulePasses E act.name (rs.map asciiLower) d := by
  obtain ⟨_, _, hf⟩ := mem_failures_check.mp hf
  rcases (mem_failures_evaluate.mp hf).2 with ⟨⟨r, hr, hnk⟩, _⟩ | ⟨_, d, hd, hfd⟩
  · obtain ⟨r₀, hr₀, rfl⟩ := List.mem_map.mp hr
    exact absurd (hk r₀ hr₀) hnk
  · refine ⟨d, hd, (mem_refsOf.mp (mem_defFailures hfd).1).2, fun hpass => ?_⟩
    rw [defFailures_eq_nil_iff.mpr (rulePasses_iff.mpr hpass)] at hfd
    exact List.not_mem_nil hfd

/-- With every resource FQN known, every failure names a value the entity lacks the
action on, as in the Go reference (spec gap G3, resolved by changing the Rust). -/
theorem rule_failures_lack_action (hwf : WellFormed p) (hk : ∀ r ∈ rs, Known p (asciiLower r))
    {f : Failure} (hf : f ∈ failures (check p E act rs)) :
    ¬ Holds E f.fqn act.name := by
  obtain ⟨_, _, hf⟩ := mem_failures_check.mp hf
  rcases (mem_failures_evaluate.mp hf).2 with ⟨⟨r, hr, hnk⟩, _⟩ | ⟨_, d, hd, hfd⟩
  · obtain ⟨r₀, hr₀, rfl⟩ := List.mem_map.mp hr
    exact absurd (hk r₀ hr₀) hnk
  · intro hh
    have := (mem_defFailures hfd).2 (hwf.rule_specified d hd)
    have h2 : holds E f.fqn act.name = true := holds_iff.mpr hh
    simp [heldBy, h2] at this

end Pdp
