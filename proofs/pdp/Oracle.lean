import Lean.Data.Json
import Pdp.Model

/-!
# `pdp-oracle`

Reads one JSON case per line on stdin and writes one JSON result per line on stdout.
It runs the same `Pdp.validate` and `Pdp.check` that `Pdp/Spec.lean` proves
theorems about.

Input:

```json
{"attributes": [{"fqn": "...", "rule": "all_of", "values": ["..."]}],
 "entitlements": {"<value fqn>": ["<action>", ...]},
 "action": "read",
 "resources": ["<value fqn>", ...]}
```

`rule` is one of `unspecified`, `all_of`, `any_of`, `hierarchy`.

Output:

```json
{"construct": "ok" | "error",
 "result": "allow" | "deny" | "error",
 "error_kind": null | "invalid_attribute_definition" | "invalid_action" | "invalid_resource",
 "failures": [{"fqn": "...", "action": "..."}, ...],
 "reason": "..."}
```

`failures` is sorted by `fqn`, then `action`. `reason` appears only when construction
fails and is diagnostic only. A line that cannot be parsed yields
`{"oracle_error": "..."}`.
-/

open Lean Pdp

namespace Oracle

def parseRule : String → Except String Rule
  | "unspecified" => .ok .unspecified
  | "all_of" => .ok .allOf
  | "any_of" => .ok .anyOf
  | "hierarchy" => .ok .hierarchy
  | s => .error s!"unknown rule {s}"

def parseAttribute (j : Json) : Except String Attribute := do
  let fqn ← j.getObjValAs? String "fqn"
  let rule ← parseRule (← j.getObjValAs? String "rule")
  let values ← j.getObjValAs? (Array String) "values"
  pure ⟨fqn, rule, values.toList⟩

def parseEntitlements (j : Json) : Except String Entitlements := do
  let obj ← j.getObj?
  obj.toList.mapM fun (k, v) => do
    let acts ← fromJson? (α := Array String) v
    pure (k, acts.toList)

def failureLt (a b : Failure) : Bool :=
  a.fqn < b.fqn || (a.fqn == b.fqn && a.action < b.action)

def failureJson (f : Failure) : Json :=
  Json.mkObj [("fqn", f.fqn), ("action", f.action)]

def runCase (j : Json) : Except String Json := do
  let attrs ← (← j.getObjValAs? (Array Json) "attributes").toList.mapM parseAttribute
  let ents ← parseEntitlements (← j.getObjVal? "entitlements")
  let action ← j.getObjValAs? String "action"
  let resources ← j.getObjValAs? (Array String) "resources"
  match validate attrs with
  | .error e =>
    pure <| Json.mkObj [("construct", "error"), ("result", "error"),
      ("error_kind", "invalid_attribute_definition"), ("failures", Json.arr #[]),
      ("reason", toString (repr e))]
  | .ok p =>
    let r := check p ents ⟨action⟩ resources.toList
    let (result, errorKind) : String × Json := match r with
      | .ok .allow => ("allow", Json.null)
      | .ok (.deny _) => ("deny", Json.null)
      | .error .invalidAction => ("error", "invalid_action")
      | .error .invalidResource => ("error", "invalid_resource")
    let fs := (failures r).toArray.qsort failureLt
    pure <| Json.mkObj [("construct", "ok"), ("result", result), ("error_kind", errorKind),
      ("failures", Json.arr (fs.map failureJson))]

partial def loop (stdin stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  let line := line.trimAsciiEnd.toString
  unless line.isEmpty do
    let out := match Json.parse line >>= runCase with
      | .ok j => j
      | .error e => Json.mkObj [("oracle_error", e)]
    stdout.putStrLn out.compress
    stdout.flush
  loop stdin stdout

end Oracle

def main : IO Unit := do
  Oracle.loop (← IO.getStdin) (← IO.getStdout)
