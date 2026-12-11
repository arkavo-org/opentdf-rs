import Pdp.Model

/-!
# Lemmas about the model

Facts about `holds`, `known`, the rule functions and `evaluate`, used by the proofs in
`Pdp/Spec.lean`. Nothing here is part of the specification.
-/

namespace Pdp

/-! ## Deciders agree with their propositions -/

theorem holds_iff {E : Entitlements} {v : Fqn} {act : String} :
    holds E v act = true ↔ Holds E v act := by
  simp [holds, Holds]

theorem known_iff {p : Policy} {v : Fqn} : known p v = true ↔ Known p v := by
  simp [known, Known]

theorem mem_refsOf {d : Attribute} {rs : List Fqn} {v : Fqn} :
    v ∈ refsOf d rs ↔ v ∈ rs ∧ v ∈ d.values := by
  simp [refsOf]

theorem isValueOf_iff {d v : Fqn} : isValueOf d v = true ↔ IsValueOf d v := by
  simp only [isValueOf, IsValueOf, Bool.and_eq_true, List.isPrefixOf_iff_prefix,
    Bool.not_eq_true', List.isEmpty_eq_false_iff, decide_eq_false_iff_not]
  constructor
  · rintro ⟨hpre, hne, hinf⟩
    refine ⟨_, ?_, hne, hinf⟩
    exact (List.prefix_iff_eq_append.mp hpre).symm
  · rintro ⟨s, hv, hne, hinf⟩
    rw [hv]
    refine ⟨List.prefix_append _ _, ?_, ?_⟩ <;> simpa using ‹_›

/-! ## Hierarchy -/

/-- `hierarchyPass` with indices: some held value is at an index ≤ every referenced
value's index. -/
theorem hierarchyPass_iff (held : Fqn → Bool) (refs : List Fqn) : ∀ l : List Fqn,
    hierarchyPass held refs l = true ↔
      ((∃ v ∈ l, v ∈ refs) →
        ∃ (j : Nat) (w : Fqn), l[j]? = some w ∧ held w = true ∧
          ∀ (k : Nat) (v : Fqn), l[k]? = some v → v ∈ refs → j ≤ k)
  | [] => by simp [hierarchyPass]
  | x :: xs => by
    have ih := hierarchyPass_iff held refs xs
    simp only [hierarchyPass, Bool.or_eq_true, Bool.and_eq_true, Bool.not_eq_true']
    constructor
    · rintro (hx | ⟨hnx, hp⟩) _
      · exact ⟨0, x, rfl, hx, fun _ _ _ _ => Nat.zero_le _⟩
      · rename_i hex
        obtain ⟨v, hv, hvr⟩ := hex
        have hnx' : x ∉ refs := fun h => by simp at hnx; exact hnx h
        have hvx : v ∈ xs := by
          rcases List.mem_cons.mp hv with rfl | h
          · exact absurd hvr hnx'
          · exact h
        obtain ⟨j, w, hjw, hw, hmin⟩ := ih.mp hp ⟨v, hvx, hvr⟩
        refine ⟨j + 1, w, by simpa using hjw, hw, ?_⟩
        intro k u hku hur
        cases k with
        | zero =>
          simp only [List.getElem?_cons_zero, Option.some.injEq] at hku
          subst hku; exact absurd hur hnx'
        | succ k =>
          simp only [List.getElem?_cons_succ] at hku
          exact Nat.succ_le_succ (hmin k u hku hur)
    · intro h
      by_cases hx : held x = true
      · exact Or.inl hx
      · right
        have hnx' : x ∉ refs := by
          intro hxr
          obtain ⟨j, w, hjw, hw, hmin⟩ := h ⟨x, by simp, hxr⟩
          have : j = 0 := Nat.le_zero.mp (hmin 0 x rfl hxr)
          subst this
          simp only [List.getElem?_cons_zero, Option.some.injEq] at hjw
          subst hjw; exact hx hw
        refine ⟨?_, ih.mpr ?_⟩
        · simpa [List.contains_iff_mem] using hnx'
        · rintro ⟨v, hv, hvr⟩
          obtain ⟨j, w, hjw, hw, hmin⟩ := h ⟨v, List.mem_cons_of_mem _ hv, hvr⟩
          cases j with
          | zero =>
            simp only [List.getElem?_cons_zero, Option.some.injEq] at hjw
            subst hjw; exact absurd hw hx
          | succ j =>
            refine ⟨j, w, by simpa using hjw, hw, fun k u hku hur => ?_⟩
            have := hmin (k + 1) u (by simpa using hku) hur
            omega

/-- A failing hierarchy has a referenced value the entity lacks the action on. -/
theorem exists_unheld_of_hierarchyPass_false (held : Fqn → Bool) (refs : List Fqn) :
    ∀ l : List Fqn, hierarchyPass held refs l = false → ∃ v ∈ refs, held v = false
  | [] => by simp [hierarchyPass]
  | x :: xs => by
    simp only [hierarchyPass, Bool.or_eq_false_iff, Bool.and_eq_false_iff, Bool.not_eq_false',
      List.contains_iff_mem]
    rintro ⟨hx, hr | hp⟩
    · exact ⟨x, hr, hx⟩
    · exact exists_unheld_of_hierarchyPass_false held refs xs hp

/-! ## Rules on the values a resource references -/

section Rules

variable (held : Fqn → Bool) (d : Attribute) (rs : List Fqn)

theorem isEmpty_refsOf_iff : (refsOf d rs).isEmpty = true ↔ ¬ ∃ v ∈ rs, v ∈ d.values := by
  simp [List.isEmpty_iff, List.eq_nil_iff_forall_not_mem, mem_refsOf]

theorem all_refsOf_iff :
    (refsOf d rs).all held = true ↔ ∀ v ∈ rs, v ∈ d.values → held v = true := by
  simp [List.all_eq_true, mem_refsOf]

theorem anyOf_refsOf_iff :
    ((refsOf d rs).isEmpty || (refsOf d rs).any held) = true ↔
      ((∃ v ∈ rs, v ∈ d.values) → ∃ v ∈ rs, v ∈ d.values ∧ held v = true) := by
  rw [Bool.or_eq_true, isEmpty_refsOf_iff]
  simp only [List.any_eq_true, mem_refsOf, and_assoc]
  constructor
  · rintro (h | h) hex
    · exact absurd hex h
    · exact h
  · intro h
    by_cases hex : ∃ v ∈ rs, v ∈ d.values
    · exact Or.inr (h hex)
    · exact Or.inl hex

theorem hierarchyPass_refsOf_iff :
    hierarchyPass held (refsOf d rs) d.values = true ↔
      ((∃ v ∈ rs, v ∈ d.values) →
        ∃ (j : Nat) (w : Fqn), d.values[j]? = some w ∧ held w = true ∧
          ∀ v ∈ rs, ∀ k : Nat, d.values[k]? = some v → j ≤ k) := by
  rw [hierarchyPass_iff]
  have hmem : ∀ k v, d.values[k]? = some v → v ∈ d.values := fun k v h =>
    List.mem_iff_getElem?.mpr ⟨k, h⟩
  constructor
  · rintro h ⟨v, hv, hvd⟩
    obtain ⟨j, w, hj, hw, hmin⟩ := h ⟨v, hvd, mem_refsOf.mpr ⟨hv, hvd⟩⟩
    exact ⟨j, w, hj, hw, fun u hu k hk => hmin k u hk (mem_refsOf.mpr ⟨hu, hmem k u hk⟩)⟩
  · rintro h ⟨v, _, hvr⟩
    obtain ⟨hv, hvd⟩ := mem_refsOf.mp hvr
    obtain ⟨j, w, hj, hw, hmin⟩ := h ⟨v, hv, hvd⟩
    exact ⟨j, w, hj, hw, fun k u hk hur => hmin u (mem_refsOf.mp hur).1 k hk⟩

end Rules

/-- `rulePasses` on a resource depends only on which values the resource carries. -/
theorem rulePasses_refsOf_congr (held : Fqn → Bool) (d : Attribute) {rs rs' : List Fqn}
    (h : ∀ v, v ∈ rs ↔ v ∈ rs') :
    rulePasses held d (refsOf d rs) = rulePasses held d (refsOf d rs') := by
  apply Bool.eq_iff_iff.mpr
  unfold rulePasses
  split
  · simp only [all_refsOf_iff, h]
  · simp only [anyOf_refsOf_iff, h]
  · simp only [hierarchyPass_refsOf_iff, h]
  · simp only [isEmpty_refsOf_iff, h]

/-! ## Failures of one definition -/

theorem mem_defFailures {held : Fqn → Bool} {d : Attribute} {refs : List Fqn} {v : Fqn}
    (h : v ∈ defFailures held d refs) : v ∈ refs ∧ (d.rule ≠ .unspecified → held v = false) := by
  unfold defFailures at h
  split at h
  · rename_i hr; exact ⟨h, fun hne => absurd hr hne⟩
  · split at h
    · simp at h
    · simp only [List.mem_filter, Bool.not_eq_true'] at h
      exact ⟨h.1, fun _ => h.2⟩

theorem defFailures_eq_nil_iff {held : Fqn → Bool} {d : Attribute} {refs : List Fqn} :
    defFailures held d refs = [] ↔ rulePasses held d refs = true := by
  unfold defFailures
  split
  · rename_i hr; simp [rulePasses, hr, List.isEmpty_iff]
  · rename_i hr
    split
    · rename_i hp; simp [hp]
    · rename_i hp
      have hpf : rulePasses held d refs = false := by simpa using hp
      have hex : ∃ v ∈ refs, held v = false := by
        unfold rulePasses at hpf
        split at hpf
        · simp only [List.all_eq_false] at hpf
          obtain ⟨v, hv, hf⟩ := hpf
          exact ⟨v, hv, by simpa using hf⟩
        · simp only [Bool.or_eq_false_iff, List.isEmpty_eq_false_iff, List.any_eq_false] at hpf
          obtain ⟨hne, hnone⟩ := hpf
          obtain ⟨v, hv⟩ := List.exists_mem_of_ne_nil _ hne
          exact ⟨v, hv, by simpa using hnone v hv⟩
        · exact exists_unheld_of_hierarchyPass_false held refs _ hpf
        · contradiction
      obtain ⟨v, hv, hf⟩ := hex
      constructor
      · intro h
        have := List.filter_eq_nil_iff.mp h v hv
        simp [hf] at this
      · intro h; exact absurd h hp

/-! ## `evaluate` -/

section Evaluate

variable {p : Policy} {held : Fqn → Bool} {a : String} {rs : List Fqn}

theorem filter_known_eq_nil_iff :
    rs.filter (fun r => !known p r) = [] ↔ ∀ r ∈ rs, Known p r := by
  simp [List.filter_eq_nil_iff, known_iff]

theorem ruleFailures_eq_nil_iff :
    (p.defs.flatMap fun d => defFailures held d (refsOf d rs)) = [] ↔
      ∀ d ∈ p.defs, rulePasses held d (refsOf d rs) = true := by
  simp [List.flatMap_eq_nil_iff, defFailures_eq_nil_iff]

theorem evaluate_eq_allow_iff :
    evaluate p held a rs = .allow ↔
      (∀ r ∈ rs, Known p r) ∧ ∀ d ∈ p.defs, rulePasses held d (refsOf d rs) = true := by
  unfold evaluate
  simp only
  split
  · rename_i hu
    simp only [reduceCtorEq, false_iff, not_and]
    exact fun hk => absurd (filter_known_eq_nil_iff.mpr hk) hu
  · rename_i hu
    simp only [Decidable.not_not] at hu
    rw [← filter_known_eq_nil_iff, ← ruleFailures_eq_nil_iff]
    split <;> simp_all

theorem evaluate_ne_deny_nil : evaluate p held a rs ≠ .deny [] := by
  unfold evaluate
  simp only
  split
  · rename_i hu; intro h; injection h with h; exact hu (List.map_eq_nil_iff.mp h)
  · split
    · simp
    · rename_i hfs; intro h; injection h with h; exact hfs (List.map_eq_nil_iff.mp h)

/-- The failures of `evaluate`: the unknown FQNs if there are any, otherwise the
definitions' failures. -/
theorem mem_failures_evaluate {f : Failure} :
    f ∈ failures (.ok (evaluate p held a rs)) ↔ f.action = a ∧
      ((∃ r ∈ rs, ¬ Known p r) ∧ f.fqn ∈ rs ∧ ¬ Known p f.fqn ∨
        (∀ r ∈ rs, Known p r) ∧ ∃ d ∈ p.defs, f.fqn ∈ defFailures held d (refsOf d rs)) := by
  unfold evaluate
  simp only
  split
  · rename_i hu
    have hu' : ∃ r ∈ rs, ¬ Known p r := by
      rw [Ne, filter_known_eq_nil_iff] at hu
      exact Classical.byContradiction fun h => hu fun r hr =>
        Classical.byContradiction fun hk => h ⟨r, hr, hk⟩
    simp only [failures, List.mem_map, List.mem_filter, Bool.not_eq_true', ← Bool.not_eq_true,
      known_iff]
    constructor
    · rintro ⟨v, ⟨hv, hk⟩, rfl⟩
      exact ⟨rfl, Or.inl ⟨hu', hv, hk⟩⟩
    · rintro ⟨ha, (⟨_, hv, hk⟩ | ⟨hall, _⟩)⟩
      · exact ⟨f.fqn, ⟨hv, hk⟩, by cases f; simp_all⟩
      · obtain ⟨r, hr, hnk⟩ := hu'; exact absurd (hall r hr) hnk
  · rename_i hu
    simp only [Decidable.not_not, filter_known_eq_nil_iff] at hu
    have hnot : ¬ ∃ r ∈ rs, ¬ Known p r := fun ⟨r, hr, hnk⟩ => hnk (hu r hr)
    split
    · rename_i hfs
      simp only [failures, List.not_mem_nil, false_iff, not_and]
      rintro _ (⟨h, _⟩ | ⟨_, d, hd, hf⟩)
      · exact hnot h
      · exact List.not_mem_nil (List.flatMap_eq_nil_iff.mp hfs d hd ▸ hf)
    · simp only [failures, List.mem_map, List.mem_flatMap]
      constructor
      · rintro ⟨v, ⟨d, hd, hv⟩, rfl⟩
        exact ⟨rfl, Or.inr ⟨hu, d, hd, hv⟩⟩
      · rintro ⟨ha, (⟨h, _⟩ | ⟨_, d, hd, hf⟩)⟩
        · exact absurd h hnot
        · exact ⟨f.fqn, ⟨d, hd, hf⟩, by cases f; simp_all⟩

theorem perm_eq_nil_iff {α} {l l' : List α} (h : l.Perm l') : l = [] ↔ l' = [] :=
  ⟨fun e => (e ▸ h).nil_eq.symm, fun e => (e ▸ h.symm).nil_eq.symm⟩

theorem perm_flatMap_of_perm {α β} {f g : α → List β} :
    ∀ {l : List α}, (∀ x ∈ l, (f x).Perm (g x)) → (l.flatMap f).Perm (l.flatMap g)
  | [], _ => by simp
  | x :: xs, h => by
    simp only [List.flatMap_cons]
    exact (h x (by simp)).append (perm_flatMap_of_perm fun y hy => h y (List.mem_cons_of_mem _ hy))

theorem defFailures_refsOf_perm (held : Fqn → Bool) (d : Attribute) {rs rs' : List Fqn}
    (h : rs.Perm rs') :
    (defFailures held d (refsOf d rs)).Perm (defFailures held d (refsOf d rs')) := by
  have hc := rulePasses_refsOf_congr held d (fun _ => h.mem_iff)
  have hr : (refsOf d rs).Perm (refsOf d rs') := h.filter _
  unfold defFailures
  split
  · exact hr
  · rw [hc]
    split
    · exact List.Perm.refl _
    · exact hr.filter _

theorem kind_ok_eq_iff {d₁ d₂ : Decision} :
    kind (.ok d₁) = kind (.ok d₂) ↔ (d₁ = .allow ↔ d₂ = .allow) := by
  cases d₁ <;> cases d₂ <;> simp [kind]

theorem evaluate_perm {rs' : List Fqn} (h : rs.Perm rs') :
    kind (.ok (evaluate p held a rs)) = kind (.ok (evaluate p held a rs')) ∧
      (failures (.ok (evaluate p held a rs))).Perm (failures (.ok (evaluate p held a rs'))) := by
  have hu : (rs.filter fun r => !known p r).Perm (rs'.filter fun r => !known p r) := h.filter _
  have hfs := perm_flatMap_of_perm (l := p.defs) (fun d _ => defFailures_refsOf_perm held d h)
  have e1 := perm_eq_nil_iff hu
  have e2 := perm_eq_nil_iff hfs
  unfold evaluate
  simp only
  by_cases h1 : (rs.filter fun r => !known p r) = []
  · have h1' := e1.mp h1
    simp only [h1, h1', ne_eq, not_true_eq_false, ↓reduceIte]
    by_cases h2 : (p.defs.flatMap fun d => defFailures held d (refsOf d rs)) = []
    · have h2' := e2.mp h2
      simp only [h2, h2', ↓reduceIte]
      exact ⟨trivial, List.Perm.refl _⟩
    · have h2' := mt e2.mpr h2
      simp only [h2, h2', ↓reduceIte]
      exact ⟨rfl, hfs.map _⟩
  · have h1' := mt e1.mpr h1
    simp only [h1, h1', ne_eq, not_false_eq_true, ↓reduceIte]
    exact ⟨rfl, hu.map _⟩

/-- The action name only labels the failures. -/
theorem evaluate_actName (a' : String) :
    kind (.ok (evaluate p held a rs)) = kind (.ok (evaluate p held a' rs)) ∧
      (failures (.ok (evaluate p held a rs))).map (·.fqn) =
        (failures (.ok (evaluate p held a' rs))).map (·.fqn) := by
  unfold evaluate
  simp only
  split
  · simp [kind, failures, List.map_map, Function.comp_def]
  · split <;> simp [kind, failures, List.map_map, Function.comp_def]

end Evaluate

/-! ## Well-formed policies -/

theorem pairwise_rel_of_ne {α} {R : α → α → Prop} {a b : α} :
    ∀ {l : List α}, l.Pairwise R → a ∈ l → b ∈ l → a ≠ b → R a b ∨ R b a
  | [], _, ha, _, _ => absurd ha List.not_mem_nil
  | _ :: _, h, ha, hb, hne => by
    rw [List.pairwise_cons] at h
    rcases List.mem_cons.mp ha with rfl | ha' <;> rcases List.mem_cons.mp hb with rfl | hb'
    · exact absurd rfl hne
    · exact Or.inl (h.1 b hb')
    · exact Or.inr (h.1 a ha')
    · exact pairwise_rel_of_ne h.2 ha' hb' hne

/-- In a well-formed policy a value belongs to at most one definition. -/
theorem WellFormed.parent_unique {p : Policy} (hwf : WellFormed p) {d d' : Attribute} {v : Fqn}
    (hd : d ∈ p.defs) (hd' : d' ∈ p.defs) (hv : v ∈ d.values) (hv' : v ∈ d'.values) :
    d' = d := by
  have hpw := (List.pairwise_flatMap.mp hwf.values_nodup).2
  by_cases e : d' = d
  · exact e
  · rcases pairwise_rel_of_ne hpw hd' hd e with h | h
    · exact absurd rfl (h v hv' v hv)
    · exact absurd rfl (h v hv v hv')

theorem defViolation_eq_none_iff {d : Attribute} :
    defViolation d = none ↔
      d.fqn ≠ "" ∧ (∀ v ∈ d.values, IsValueOf d.fqn v) ∧ d.rule ≠ .unspecified := by
  unfold defViolation
  by_cases hf : d.fqn = ""
  · simp [hf]
  · rw [ite_eq_right hf]
    split
    · rename_i v hv
      have hbad := List.find?_some hv
      have hmem := List.mem_of_find?_eq_some hv
      simp only [reduceCtorEq, false_iff, not_and]
      intro _ hall
      have := isValueOf_iff.mpr (hall v hmem)
      simp [this] at hbad
    · rename_i hv
      rw [List.find?_eq_none] at hv
      have hall : ∀ v ∈ d.values, IsValueOf d.fqn v := fun v hv' =>
        isValueOf_iff.mp (by simpa using hv v hv')
      by_cases hu : d.rule = .unspecified
      · simp [hu]
      · simp only [hu, ↓reduceIte, hf, ne_eq, not_false_eq_true, true_and, and_true]
        exact ⟨fun _ => hall, fun _ => trivial⟩

end Pdp
