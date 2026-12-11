import Pdp.Ascii

/-!
# Access PDP model

A model of `opentdf::pdp::AccessPdp`, written from the documented semantics
(the doc comments on `AccessPdp::new` and `AccessPdp::check`, the `pdp` module
docs) and the Go reference `evaluateDefinition` / `allOfRule` / `anyOfRule` /
`hierarchyRule`, adjusted for the known Rust-vs-Go differences (see
`proofs/pdp/README.md`). It is deliberately *not* a transliteration of
`engine.rs`: there are no index maps and no grouping step.

Fields that do not affect decisions (`Value.value`, `Value.id`, `Attribute.id`,
`Attribute.namespace`) are left out.
-/

namespace Pdp

/-- An attribute value FQN or definition FQN. -/
abbrev Fqn := String

/-- How a definition's values combine on a resource (`AttributeRule`). -/
inductive Rule where
  | unspecified
  | allOf
  | anyOf
  | hierarchy
  deriving DecidableEq, Repr, Inhabited

/-- An attribute definition as passed to `AccessPdp::new`: its FQN, rule, and the
FQNs of its values in definition order. For `hierarchy`, index 0 is the highest
value. -/
structure Attribute where
  fqn : Fqn
  rule : Rule
  values : List Fqn
  deriving DecidableEq, Repr, Inhabited

/-- `AccessPdp::new` lowercases (ASCII) definition and value FQNs before it
validates them. -/
def Attribute.normalize (a : Attribute) : Attribute :=
  { a with fqn := asciiLower a.fqn, values := a.values.map asciiLower }

/-- A constructed PDP: the normalized definitions, in input order. -/
structure Policy where
  defs : List Attribute
  deriving DecidableEq, Repr, Inhabited

/-- The policy `AccessPdp::new` would build from `attrs`, if it accepts them. -/
def Policy.ofAttributes (attrs : List Attribute) : Policy :=
  ⟨attrs.map Attribute.normalize⟩

/-! ## Well-formedness (what `AccessPdp::new` accepts) -/

/-- The separator between a definition FQN and a value name. -/
def valueSep : List Char := "/value/".toList

/-- `v` is a direct child value of definition FQN `d`: `v = d ++ "/value/" ++ s`
where `s` is non-empty and does not itself contain `/value/`. -/
def IsValueOf (d v : Fqn) : Prop :=
  ∃ s : List Char, v.toList = d.toList ++ valueSep ++ s ∧ s ≠ [] ∧ ¬ valueSep <:+: s

/-- The invariants `AccessPdp::new` establishes. -/
structure WellFormed (p : Policy) : Prop where
  /-- Every definition and value FQN is already ASCII-lowercase. -/
  normalized : ∀ d ∈ p.defs, asciiLower d.fqn = d.fqn ∧ ∀ v ∈ d.values, asciiLower v = v
  /-- No definition FQN is empty. -/
  fqn_nonempty : ∀ d ∈ p.defs, d.fqn ≠ ""
  /-- Every value FQN is `<def>/value/<non-empty, no nested /value/>`. -/
  value_child : ∀ d ∈ p.defs, ∀ v ∈ d.values, IsValueOf d.fqn v
  /-- No definition has the `Unspecified` rule. -/
  rule_specified : ∀ d ∈ p.defs, d.rule ≠ .unspecified
  /-- Definition FQNs are distinct. -/
  defs_nodup : (p.defs.map (·.fqn)).Nodup
  /-- Value FQNs are distinct, within a definition and across definitions. This is
  not implied by `value_child`: definitions `a` and `a/value` both accept
  `a/value/value/q`. -/
  values_nodup : (p.defs.flatMap (·.values)).Nodup

/-! ## `validate`: the executable form of `AccessPdp::new` -/

/-- Why `validate` rejected the definitions. `AccessPdp::new` reports all of these as
`PdpError::InvalidAttributeDefinition`; the reason is diagnostic only. -/
inductive ConstructError where
  | emptyDefinitionFqn
  | valueNotChild (defFqn value : Fqn)
  | unspecifiedRule (defFqn : Fqn)
  | duplicateDefinition
  | duplicateValue
  deriving DecidableEq, Repr, Inhabited

/-- Decide `IsValueOf d v`. -/
def isValueOf (d v : Fqn) : Bool :=
  let pre := d.toList ++ valueSep
  pre.isPrefixOf v.toList &&
    let s := v.toList.drop pre.length
    !s.isEmpty && !decide (valueSep <:+: s)

/-- The first per-definition violation in `d`, if any. -/
def defViolation (d : Attribute) : Option ConstructError :=
  if d.fqn = "" then some .emptyDefinitionFqn
  else match d.values.find? (fun v => !isValueOf d.fqn v) with
    | some v => some (.valueNotChild d.fqn v)
    | none => if d.rule = .unspecified then some (.unspecifiedRule d.fqn) else none

/-- Build a policy from attribute definitions, as `AccessPdp::new` does: normalize,
then reject anything that is not `WellFormed`. -/
def validate (attrs : List Attribute) : Except ConstructError Policy :=
  let p := Policy.ofAttributes attrs
  match p.defs.findSome? defViolation with
  | some e => .error e
  | none =>
    if !decide (p.defs.map (·.fqn)).Nodup then .error .duplicateDefinition
    else if !decide (p.defs.flatMap (·.values)).Nodup then .error .duplicateValue
    else .ok p

/-! ## Requests and decisions -/

/-- The requested action. Only the name takes part in matching. -/
structure Action where
  name : String
  deriving DecidableEq, Repr, Inhabited

/-- Entitlements as the PEP passes them: an association list from value FQN to
action names, both as the caller spelled them. Several keys may lowercase to the same
FQN; their actions are merged (the semantics below quantifies over every entry). -/
abbrev Entitlements := List (Fqn × List String)

/-- The entity holds action `act` on the (normalized) value FQN `v`: some key
lowercases to `v`, and one of its actions equals `act` up to ASCII case. This is the
only way `check` reads entitlements. -/
def Holds (E : Entitlements) (v : Fqn) (act : String) : Prop :=
  ∃ k xs, (k, xs) ∈ E ∧ asciiLower k = v ∧ ∃ x ∈ xs, asciiLower x = asciiLower act

/-- Decide `Holds`. -/
def holds (E : Entitlements) (v : Fqn) (act : String) : Bool :=
  E.any fun e => asciiLower e.1 == v && e.2.any fun x => asciiLower x == asciiLower act

/-- One entry of a `Deny`: a value FQN (normalized) and the requested action name
(as the caller spelled it). -/
structure Failure where
  fqn : Fqn
  action : String
  deriving DecidableEq, Repr, Inhabited

inductive Decision where
  | allow
  | deny (failures : List Failure)
  deriving DecidableEq, Repr, Inhabited

/-- Request errors (`PdpError::InvalidAction`, `PdpError::InvalidResource`). -/
inductive CheckError where
  | invalidAction
  | invalidResource
  deriving DecidableEq, Repr, Inhabited

/-! ## `check` -/

/-- `v` is a value of some definition in the policy. -/
def Known (p : Policy) (v : Fqn) : Prop := ∃ d ∈ p.defs, v ∈ d.values

/-- Decide `Known`. -/
def known (p : Policy) (v : Fqn) : Bool := p.defs.any (·.values.contains v)

/-- The resource values (normalized, in request order, with repeats) that belong to
definition `d`. -/
def refsOf (d : Attribute) (rs : List Fqn) : List Fqn := rs.filter (d.values.contains ·)

/-! The rule functions below see the entitlements only through `held v`, which is
`holds E v act` for the requested action: that is the only way `check` reads them. -/

/-- Hierarchy: walk the definition's values from the highest. The first value that is
either held or referenced decides: held means the entity holds the action at or above
the highest referenced value (pass); referenced-but-not-held means it does not (fail).
If no value is referenced, the rule passes. -/
def hierarchyPass (held : Fqn → Bool) (refs : List Fqn) : List Fqn → Bool
  | [] => true
  | v :: vs => held v || (!refs.contains v && hierarchyPass held refs vs)

/-- Whether definition `d` passes for its referenced values `refs`. -/
def rulePasses (held : Fqn → Bool) (d : Attribute) (refs : List Fqn) : Bool :=
  match d.rule with
  | .allOf => refs.all held
  | .anyOf => refs.isEmpty || refs.any held
  | .hierarchy => hierarchyPass held refs d.values
  -- Unreachable for well-formed policies; fail closed.
  | .unspecified => refs.isEmpty

/-- The failure FQNs definition `d` contributes: none if it passes, otherwise the
referenced values the entity lacks the action on (as the Go reference does). -/
def defFailures (held : Fqn → Bool) (d : Attribute) (refs : List Fqn) : List Fqn :=
  match d.rule with
  -- Unreachable for well-formed policies; fail closed.
  | .unspecified => refs
  | _ => if rulePasses held d refs then [] else refs.filter (fun v => !held v)

/-- The decision for normalized resource FQNs `rs`, given which values are held.
If any FQN is unknown, the result is `deny` listing exactly the unknown ones (spec
gap G1). Otherwise it is `allow` iff every definition passes its rule on the resource
values that belong to it; `deny` lists every definition's failures, in policy order,
then request order. Failure action names are `actName` as given (spec gap G2). -/
def evaluate (p : Policy) (held : Fqn → Bool) (actName : String) (rs : List Fqn) :
    Decision :=
  let fail := fun (v : Fqn) => ({ fqn := v, action := actName } : Failure)
  let unknown := rs.filter (fun r => !known p r)
  if unknown ≠ [] then .deny (unknown.map fail)
  else
    let fs := p.defs.flatMap fun d => defFailures held d (refsOf d rs)
    if fs = [] then .allow else .deny (fs.map fail)

/-- `AccessPdp::check`. An empty action name is `invalidAction`; otherwise an empty
resource list is `invalidResource` (spec gap G5: precedence when both are empty).
Otherwise resource FQNs are lowercased and `evaluate`d. -/
def check (p : Policy) (E : Entitlements) (act : Action) (rs : List Fqn) :
    Except CheckError Decision :=
  if act.name = "" then .error .invalidAction
  else if rs = [] then .error .invalidResource
  else .ok (evaluate p (fun v => holds E v act.name) act.name (rs.map asciiLower))

/-! ## Observations used by the theorems and the oracle -/

/-- The kind of a `check` result: what the security contract compares. -/
inductive Kind where
  | allow
  | deny
  | error (e : CheckError)
  deriving DecidableEq, Repr, Inhabited

def kind : Except CheckError Decision → Kind
  | .ok .allow => .allow
  | .ok (.deny _) => .deny
  | .error e => .error e

/-- The failures of a `check` result (empty for `allow` and for errors). -/
def failures : Except CheckError Decision → List Failure
  | .ok (.deny fs) => fs
  | _ => []

end Pdp
