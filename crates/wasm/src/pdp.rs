//! The Access PDP for JavaScript PEPs (browser and edge workers).
//!
//! Exposes [`opentdf::pdp::AccessPdp`] as the `AccessPdp` class: build it
//! from the platform's attribute definitions (protojson, as
//! `ListAttributes` returns them), then call `check` per request. Nothing
//! here does I/O; fetching definitions and entitlements is the caller's job.

use std::collections::HashMap;

use opentdf::pdp::{self, AccessDecision, Action, PdpOptions};
use serde::Serialize;
use wasm_bindgen::prelude::*;

/// A local Access PDP over a fixed set of attribute definitions.
#[wasm_bindgen(js_name = AccessPdp)]
pub struct WasmAccessPdp {
    inner: pdp::AccessPdp,
}

#[derive(Serialize)]
struct FailureOut<'a> {
    fqn: &'a str,
    action: &'a str,
}

#[derive(Serialize)]
#[serde(tag = "decision", rename_all = "lowercase")]
enum DecisionOut<'a> {
    Allow,
    Deny { failures: Vec<FailureOut<'a>> },
}

#[wasm_bindgen(js_class = AccessPdp)]
impl WasmAccessPdp {
    /// Build the PDP from platform protojson: a `ListAttributesResponse`
    /// body, an array of `policy.Attribute`, or one. Throws if a definition
    /// is invalid or its rule is unknown or unspecified.
    #[wasm_bindgen(constructor)]
    pub fn new(attributes_protojson: &str) -> Result<WasmAccessPdp, JsError> {
        let attributes = pdp::from_proto::attributes_from_protojson(attributes_protojson)?;
        let inner = pdp::AccessPdp::new(attributes, PdpOptions::default())?;
        Ok(Self { inner })
    }

    /// Decide whether an entity may perform `action` on a resource.
    ///
    /// - `entitlements_json`: `{"<attribute value FQN>": ["read", ...], ...}`
    /// - `resources_json`: the resource's attribute value FQNs, `["...", ...]`
    ///
    /// Returns `{"decision":"allow"}` or
    /// `{"decision":"deny","failures":[{"fqn":"...","action":"..."}]}`.
    /// Throws on an empty action or resource list, or malformed JSON.
    pub fn check(
        &self,
        entitlements_json: &str,
        action: &str,
        resources_json: &str,
    ) -> Result<String, JsError> {
        let entitlements: HashMap<String, Vec<String>> = serde_json::from_str(entitlements_json)
            .map_err(|e| JsError::new(&format!("entitlements: {e}")))?;
        let resources: Vec<String> = serde_json::from_str(resources_json)
            .map_err(|e| JsError::new(&format!("resources: {e}")))?;
        let decision = self
            .inner
            .check(&entitlements, &Action::new(action), &resources)?;
        let out = match &decision {
            AccessDecision::Allow => DecisionOut::Allow,
            AccessDecision::Deny { failures } => DecisionOut::Deny {
                failures: failures
                    .iter()
                    .map(|f| FailureOut {
                        fqn: &f.attribute_value_fqn,
                        action: &f.action_name,
                    })
                    .collect(),
            },
        };
        serde_json::to_string(&out).map_err(|e| JsError::new(&e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_bindgen_test::*;

    const CATALOG: &str = r#"{"attributes":[{
        "namespace": {"name": "demo.com"},
        "name": "level",
        "rule": "ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY",
        "values": [{"value": "high"}, {"value": "low"}]
    }]}"#;

    #[wasm_bindgen_test]
    fn checks_against_protojson_catalog() {
        let pdp = WasmAccessPdp::new(CATALOG).unwrap();
        let ents = r#"{"https://demo.com/attr/level/value/high":["read"]}"#;
        assert_eq!(
            pdp.check(ents, "read", r#"["https://demo.com/attr/level/value/low"]"#)
                .unwrap(),
            r#"{"decision":"allow"}"#
        );
        assert_eq!(
            pdp.check("{}", "read", r#"["https://demo.com/attr/level/value/low"]"#)
                .unwrap(),
            r#"{"decision":"deny","failures":[{"fqn":"https://demo.com/attr/level/value/low","action":"read"}]}"#
        );
    }

    #[wasm_bindgen_test]
    fn refuses_unspecified_rules_and_bad_requests() {
        assert!(WasmAccessPdp::new(r#"{"fqn":"https://a.com/attr/x"}"#).is_err());
        let pdp = WasmAccessPdp::new(CATALOG).unwrap();
        assert!(pdp.check("{}", "", r#"["x"]"#).is_err());
        assert!(pdp.check("{}", "read", "[]").is_err());
        assert!(pdp.check("not json", "read", r#"["x"]"#).is_err());
    }
}
