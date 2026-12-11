import Pdp.Model

/-!
# Examples: the behavioral contract of `src/pdp/tests.rs`

Each `#guard` below reproduces a test in `src/pdp/tests.rs` (named in the comment),
evaluated against the model. `registered_resource_value_parse_handles_resm_correctly`
tests `identifier.rs` and is out of scope.
-/

namespace Pdp.Examples

open Pdp

def defFqn (ns name : String) : Fqn := "https://" ++ ns ++ "/attr/" ++ name
def valFqn (ns name v : String) : Fqn := defFqn ns name ++ "/value/" ++ v

def nsBase := "test.example.com"
def nsSecondary := "secondary.example.org"

def classification : Attribute :=
  ⟨defFqn nsBase "classification", .hierarchy,
    ["topsecret", "secret", "confidential", "public"].map (valFqn nsBase "classification")⟩
def department : Attribute :=
  ⟨defFqn nsBase "department", .anyOf,
    ["engineering", "finance", "sales"].map (valFqn nsBase "department")⟩
def country : Attribute :=
  ⟨defFqn nsBase "country", .allOf, ["usa", "uk"].map (valFqn nsBase "country")⟩
def project : Attribute :=
  ⟨defFqn nsSecondary "project", .anyOf, ["alpha", "beta"].map (valFqn nsSecondary "project")⟩

def cls (v : String) : Fqn := valFqn nsBase "classification" v
def dept (v : String) : Fqn := valFqn nsBase "department" v
def ctry (v : String) : Fqn := valFqn nsBase "country" v
def proj (v : String) : Fqn := valFqn nsSecondary "project" v

def accepts (attrs : List Attribute) : Bool :=
  match validate attrs with
  | .ok _ => true
  | .error _ => false

/-- Build the policy (must be accepted) and run `check`. -/
def run (attrs : List Attribute) (E : Entitlements) (act : String) (rs : List Fqn) :
    Except CheckError Decision :=
  match validate attrs with
  | .ok p => check p E ⟨act⟩ rs
  | .error _ => .error .invalidResource  -- not reached by the examples below

def kindOf (attrs : List Attribute) (E : Entitlements) (act : String) (rs : List Fqn) : Kind :=
  kind (run attrs E act rs)

def failuresOf (attrs : List Attribute) (E : Entitlements) (act : String) (rs : List Fqn) :
    List Failure :=
  failures (run attrs E act rs)

-- rejects_construction_with_unspecified_rule
#guard !accepts [⟨defFqn nsBase "broken", .unspecified, []⟩]

-- check_requires_action_name
#guard kindOf [classification] [(cls "secret", ["read"])] "" [cls "secret"]
  == .error .invalidAction

-- check_requires_resource_fqn
#guard kindOf [classification] [(cls "secret", ["read"])] "read" [] == .error .invalidResource

-- unknown_attribute_value_denies
#guard kindOf [classification] [(cls "secret", ["read"])] "read" [cls "cosmic"] == .deny

-- empty_policy_denies_everything
#guard kindOf [] [] "read" [cls "secret"] == .deny

-- empty_entitlements_denies
#guard kindOf [classification] [] "read" [cls "secret"] == .deny

-- hierarchy_grants_when_entitled_to_higher_value
#guard kindOf [classification] [(cls "topsecret", ["read"])] "read" [cls "secret"] == .allow

-- hierarchy_grants_for_exact_match
#guard kindOf [classification] [(cls "secret", ["read"])] "read" [cls "secret"] == .allow

-- hierarchy_denies_when_entitled_to_lower_value
#guard kindOf [classification] [(cls "confidential", ["read"])] "read" [cls "secret"] == .deny

-- hierarchy_with_multiple_resource_values_uses_highest
#guard kindOf [classification] [(cls "secret", ["read"])] "read"
  [cls "secret", cls "confidential"] == .allow
#guard kindOf [classification] [(cls "confidential", ["read"])] "read"
  [cls "secret", cls "confidential"] == .deny

-- all_of_requires_every_value
#guard kindOf [country] [(ctry "usa", ["read"]), (ctry "uk", ["read"])] "read"
  [ctry "usa", ctry "uk"] == .allow
#guard failuresOf [country] [(ctry "usa", ["read"])] "read" [ctry "usa", ctry "uk"]
  == [⟨ctry "uk", "read"⟩]

-- any_of_requires_at_least_one
#guard kindOf [department] [(dept "engineering", ["read"])] "read"
  [dept "engineering", dept "finance"] == .allow
#guard kindOf [department] [] "read" [dept "engineering", dept "finance"] == .deny

-- missing_action_denies
#guard kindOf [department] [(dept "engineering", ["read"])] "delete" [dept "engineering"]
  == .deny

-- action_match_is_case_insensitive
#guard kindOf [department] [(dept "engineering", ["READ"])] "read" [dept "engineering"]
  == .allow

-- fqn_match_is_case_insensitive
#guard kindOf [department] [(dept "engineering", ["read"])] "read"
  ["HTTPS://TEST.EXAMPLE.COM/ATTR/DEPARTMENT/VALUE/ENGINEERING"] == .allow

-- combined_rules_all_must_pass
#guard kindOf [classification, department, country]
  [(cls "secret", ["read"]), (dept "engineering", ["read"]), (ctry "usa", ["read"])] "read"
  [cls "secret", dept "engineering", ctry "usa"] == .allow
#guard kindOf [classification, department, country]
  [(cls "secret", ["read"]), (dept "engineering", ["read"])] "read"
  [cls "secret", dept "engineering", ctry "usa"] == .deny

-- cross_namespace_resources_evaluate_independently
#guard kindOf [classification, project]
  [(cls "secret", ["read"]), (proj "alpha", ["read", "create"])] "create"
  [cls "secret", proj "alpha"] == .deny
#guard kindOf [classification, project]
  [(cls "secret", ["read"]), (proj "alpha", ["read", "create"])] "read"
  [cls "secret", proj "alpha"] == .allow

-- deny_surfaces_failures_for_each_unsatisfied_value
#guard (failuresOf [classification, department] [] "update"
  [cls "secret", dept "engineering"]).length == 2
#guard (failuresOf [classification, department] [] "update"
  [cls "secret", dept "engineering"]).all (·.action == "update")

-- caller_constructed_mixed_case_attribute_still_matches
#guard kindOf
  [⟨"https://Mixed.Example/attr/Clearance", .hierarchy,
    ["https://Mixed.Example/attr/Clearance/value/TopSecret",
     "https://Mixed.Example/attr/Clearance/value/Secret"]⟩]
  [("https://mixed.example/attr/clearance/value/topsecret", ["read"])] "read"
  ["https://Mixed.Example/attr/Clearance/value/Secret"] == .allow

-- validator_rejects_sibling_prefix_overlap
#guard !accepts [⟨"https://example.com/attr/foo", .anyOf,
  ["https://example.com/attr/foobar/value/x"]⟩]

-- validator_accepts_proper_child_value_fqn
#guard accepts [⟨"https://example.com/attr/foo", .anyOf, ["https://example.com/attr/foo/value/x"]⟩]

-- validator_rejects_duplicate_definitions_and_values
#guard !accepts
  [⟨"https://example.com/attr/foo", .anyOf, ["https://example.com/attr/foo/value/a"]⟩,
   ⟨"https://EXAMPLE.COM/attr/FOO", .anyOf, ["https://example.com/attr/foo/value/b"]⟩]
#guard !accepts [⟨"https://example.com/attr/foo", .hierarchy,
  ["https://example.com/attr/foo/value/a", "https://example.com/attr/foo/value/A"]⟩]

-- check_merges_actions_for_case_colliding_entitlement_keys
#guard kindOf [⟨"https://example.com/attr/tag", .anyOf, ["https://example.com/attr/tag/value/a"]⟩]
  [("https://example.com/attr/tag/value/a", ["read"]),
   ("https://EXAMPLE.COM/attr/TAG/value/A", ["write"])] "read"
  ["https://example.com/attr/tag/value/a"] == .allow
#guard kindOf [⟨"https://example.com/attr/tag", .anyOf, ["https://example.com/attr/tag/value/a"]⟩]
  [("https://example.com/attr/tag/value/a", ["read"]),
   ("https://EXAMPLE.COM/attr/TAG/value/A", ["write"])] "write"
  ["https://example.com/attr/tag/value/a"] == .allow

/-! ## Further cases (not in `tests.rs`) -/

-- The `mod.rs` doc example: a TOPSECRET entitlement satisfies a SECRET resource.
#guard kindOf
  [⟨"https://acme.com/attr/classification", .hierarchy,
    ["https://acme.com/attr/classification/value/topsecret",
     "https://acme.com/attr/classification/value/secret",
     "https://acme.com/attr/classification/value/public"]⟩]
  [("https://acme.com/attr/classification/value/topsecret", ["read"])] "read"
  ["https://acme.com/attr/classification/value/secret"] == .allow

-- Each of `a` and `a/value` accepts `a/value/value/q` as a child; together they are
-- rejected only because value FQNs must be globally distinct.
#guard accepts [⟨"a", .anyOf, ["a/value/value/q"]⟩]
#guard accepts [⟨"a/value", .anyOf, ["a/value/value/q"]⟩]
#guard !accepts [⟨"a", .anyOf, ["a/value/value/q"]⟩, ⟨"a/value", .anyOf, ["a/value/value/q"]⟩]

-- Empty or nested value names are rejected.
#guard !accepts [⟨"a", .anyOf, ["a/value/"]⟩]
#guard !accepts [⟨"a", .anyOf, ["a/value/b/value/c"]⟩]
#guard !accepts [⟨"", .anyOf, []⟩]

-- Unknown FQNs short-circuit: the deny lists only the unknown FQNs, lowercased (G1).
#guard failuresOf [classification] [] "Read" [cls "secret", "HTTPS://X/Y"]
  == [⟨"https://x/y", "Read"⟩]

-- A failing hierarchy lists only the referenced values the entity lacks the action on,
-- as Go does (G3): `public` is held, so only `secret` fails.
#guard failuresOf [classification] [(cls "public", ["read"])] "read" [cls "secret", cls "public"]
  == [⟨cls "secret", "read"⟩]

-- ASCII-only case folding: `İ` (U+0130) and `K` (U+212A, Kelvin) are not folded.
#guard kindOf [⟨"a", .anyOf, ["a/value/İ"]⟩] [("a/value/i", ["read"])] "read"
  ["a/value/İ"] == .deny
#guard kindOf [⟨"a", .anyOf, ["a/value/k"]⟩] [("a/value/k", ["read"])] "read"
  ["a/value/K"] == .deny
#guard kindOf [⟨"a", .anyOf, ["a/value/k"]⟩] [("a/value/k", ["READ"])] "read"
  ["A/VALUE/K"] == .allow

-- Error precedence: empty action and empty resources is `invalidAction` (G5).
#guard kindOf [classification] [] "" [] == .error .invalidAction

end Pdp.Examples
