//! Attribute definitions from the platform's protojson.
//!
//! A PEP that loads its attribute catalog from the OpenTDF platform gets
//! `policy.Attribute` messages as protojson, for example from
//! `ListAttributes` (`{"attributes": [...]}`). The types here mirror that
//! wire shape. [`attributes_from_protojson`] converts it into the
//! [`Attribute`] definitions [`AccessPdp::new`](super::AccessPdp::new) takes.
//!
//! The conversion fails closed:
//!
//! - A rule other than the four `ATTRIBUTE_RULE_TYPE_ENUM_*` names (or their
//!   numbers `0`–`3`) is an error. A missing rule is `UNSPECIFIED`, which
//!   protojson omits as the default, and `AccessPdp::new` rejects it.
//! - A definition or value whose `fqn` disagrees with the FQN its namespace,
//!   name and value spell is an error. When `fqn` is absent, it is derived
//!   from them (`https://<namespace>/attr/<name>/value/<value>`).
//! - A definition or value marked `"active": false` is left out, so a
//!   resource tagged with it is denied as unknown.
//!
//! Fields the PDP does not use (grants, KAS keys, subject mappings, metadata)
//! are ignored.
//!
//! # Example: refreshing the PDP from the platform
//!
//! ```
//! use std::sync::{Arc, RwLock};
//! use opentdf::pdp::{AccessPdp, PdpOptions, from_proto::attributes_from_protojson};
//!
//! // The body of a ListAttributes response, fetched on a timer by the PEP
//! let body = r#"{"attributes":[{
//!     "namespace": {"name": "demo.com"},
//!     "name": "level",
//!     "rule": "ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY",
//!     "values": [{"value": "high"}, {"value": "low"}]
//! }]}"#;
//!
//! let pdp = Arc::new(RwLock::new(AccessPdp::new(vec![], PdpOptions::default())?));
//! // On each refresh: build the new PDP first, then swap it in, so a bad
//! // response leaves the previous policy in force.
//! let fresh = AccessPdp::new(attributes_from_protojson(body)?, PdpOptions::default())?;
//! *pdp.write().unwrap() = fresh;
//! # Ok::<(), opentdf::pdp::PdpError>(())
//! ```

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::engine::PdpError;
use super::types::{Attribute, AttributeRule, Namespace, Value};

/// `policy.AttributeRuleTypeEnum`, as protojson writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProtoRule {
    #[default]
    Unspecified,
    AllOf,
    AnyOf,
    Hierarchy,
}

impl ProtoRule {
    const NAMES: [(&'static str, ProtoRule); 4] = [
        (
            "ATTRIBUTE_RULE_TYPE_ENUM_UNSPECIFIED",
            ProtoRule::Unspecified,
        ),
        ("ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF", ProtoRule::AllOf),
        ("ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF", ProtoRule::AnyOf),
        ("ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY", ProtoRule::Hierarchy),
    ];

    fn name(self) -> &'static str {
        Self::NAMES
            .iter()
            .find(|(_, r)| *r == self)
            .map(|(n, _)| *n)
            .expect("every rule is named")
    }
}

impl Serialize for ProtoRule {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for ProtoRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        // protojson writes enum names; it reads (and some encoders write) numbers.
        match serde_json::Value::deserialize(deserializer)? {
            serde_json::Value::String(s) => Self::NAMES
                .iter()
                .find(|(n, _)| *n == s)
                .map(|(_, r)| *r)
                .ok_or_else(|| D::Error::custom(format!("unknown attribute rule {s:?}"))),
            serde_json::Value::Number(n) => match n.as_u64() {
                Some(i) if i < 4 => Ok(Self::NAMES[i as usize].1),
                _ => Err(D::Error::custom(format!("unknown attribute rule {n}"))),
            },
            other => Err(D::Error::custom(format!(
                "attribute rule must be a name, got {other}"
            ))),
        }
    }
}

impl From<ProtoRule> for AttributeRule {
    fn from(rule: ProtoRule) -> Self {
        match rule {
            ProtoRule::Unspecified => AttributeRule::Unspecified,
            ProtoRule::AllOf => AttributeRule::AllOf,
            ProtoRule::AnyOf => AttributeRule::AnyOf,
            ProtoRule::Hierarchy => AttributeRule::Hierarchy,
        }
    }
}

impl From<AttributeRule> for ProtoRule {
    fn from(rule: AttributeRule) -> Self {
        match rule {
            AttributeRule::Unspecified => ProtoRule::Unspecified,
            AttributeRule::AllOf => ProtoRule::AllOf,
            AttributeRule::AnyOf => ProtoRule::AnyOf,
            AttributeRule::Hierarchy => ProtoRule::Hierarchy,
        }
    }
}

/// `policy.Namespace`: the fields the PDP reads.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProtoNamespace {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fqn: String,
}

/// `policy.Value`: the fields the PDP reads.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProtoValue {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub value: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fqn: String,
    /// `google.protobuf.BoolValue`; absent means active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
}

/// `policy.Attribute`: the fields the PDP reads.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProtoAttribute {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<ProtoNamespace>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default)]
    pub rule: ProtoRule,
    #[serde(default)]
    pub values: Vec<ProtoValue>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fqn: String,
    /// `google.protobuf.BoolValue`; absent means active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<bool>,
}

fn invalid(msg: String) -> PdpError {
    PdpError::InvalidAttributeDefinition(format!("protojson: {msg}"))
}

/// One path segment of a derived FQN: non-empty, no `/`.
fn segment<'a>(what: &str, s: &'a str) -> Result<&'a str, PdpError> {
    if s.is_empty() || s.contains('/') {
        return Err(invalid(format!("{what} {s:?} cannot form an FQN")));
    }
    Ok(s)
}

/// `given` if set, else `derived`; when both exist they must agree up to
/// ASCII case, as the PDP compares FQNs.
fn reconcile(what: &str, given: &str, derived: Option<String>) -> Result<String, PdpError> {
    match (given.is_empty(), derived) {
        (false, Some(d)) if !given.eq_ignore_ascii_case(&d) => Err(invalid(format!(
            "{what} fqn {given:?} does not match {d:?}"
        ))),
        (false, _) => Ok(given.to_string()),
        (true, Some(d)) => Ok(d),
        (true, None) => Err(invalid(format!(
            "{what} has no fqn and no name to derive one"
        ))),
    }
}

impl ProtoAttribute {
    /// The definition FQN its namespace and name spell, if they are set.
    fn derived_fqn(&self) -> Result<Option<String>, PdpError> {
        let Some(ns) = &self.namespace else {
            return Ok(None);
        };
        if self.name.is_empty() {
            return Ok(None);
        }
        let name = segment("attribute name", &self.name)?;
        let base = if !ns.fqn.is_empty() {
            ns.fqn.trim_end_matches('/').to_string()
        } else if !ns.name.is_empty() {
            format!("https://{}", segment("namespace", &ns.name)?)
        } else {
            return Ok(None);
        };
        Ok(Some(format!("{base}/attr/{name}")))
    }

    /// The PDP definition, or `None` if the definition is inactive. Inactive
    /// values are left out of it.
    pub fn into_pdp(self) -> Result<Option<Attribute>, PdpError> {
        if self.active == Some(false) {
            return Ok(None);
        }
        let fqn = reconcile("attribute", &self.fqn, self.derived_fqn()?)?;
        let mut values = Vec::with_capacity(self.values.len());
        for v in self.values {
            if v.active == Some(false) {
                continue;
            }
            let derived = if v.value.is_empty() {
                None
            } else {
                Some(format!("{fqn}/value/{}", segment("value", &v.value)?))
            };
            values.push(Value {
                fqn: reconcile("value", &v.fqn, derived)?,
                id: v.id,
                value: v.value,
            });
        }
        Ok(Some(Attribute {
            id: self.id,
            fqn,
            rule: self.rule.into(),
            values,
            namespace: self.namespace.map(|ns| Namespace {
                id: ns.id,
                name: ns.name,
                fqn: ns.fqn,
            }),
        }))
    }
}

impl From<&Attribute> for ProtoAttribute {
    fn from(attr: &Attribute) -> Self {
        Self {
            id: attr.id.clone(),
            namespace: attr.namespace.as_ref().map(|ns| ProtoNamespace {
                id: ns.id.clone(),
                name: ns.name.clone(),
                fqn: ns.fqn.clone(),
            }),
            name: String::new(),
            rule: attr.rule.into(),
            values: attr
                .values
                .iter()
                .map(|v| ProtoValue {
                    id: v.id.clone(),
                    value: v.value.clone(),
                    fqn: v.fqn.clone(),
                    active: None,
                })
                .collect(),
            fqn: attr.fqn.clone(),
            active: None,
        }
    }
}

/// Members of a `ListAttributesResponse` other than `attributes`; an object
/// with only these is an empty response, because protojson leaves out an
/// empty repeated field.
const LIST_RESPONSE_ONLY_MEMBERS: &[&str] = &["pagination"];

/// Read the top-level shape explicitly rather than by trying each in turn: an
/// untagged enum would read `{}` (an empty `ListAttributesResponse`) as one
/// attribute with every field defaulted, and report a misleading error for a
/// list whose entries are malformed.
fn catalog_entries(json: &str) -> Result<Vec<ProtoAttribute>, PdpError> {
    let parsed: serde_json::Value =
        serde_json::from_str(json).map_err(|e| invalid(e.to_string()))?;
    let entries = |value: serde_json::Value| {
        serde_json::from_value::<Vec<ProtoAttribute>>(value).map_err(|e| invalid(e.to_string()))
    };
    match parsed {
        serde_json::Value::Array(_) => entries(parsed),
        serde_json::Value::Object(mut members) => match members.remove("attributes") {
            Some(serde_json::Value::Null) => Ok(Vec::new()),
            Some(list) => entries(list),
            None if members
                .keys()
                .all(|k| LIST_RESPONSE_ONLY_MEMBERS.contains(&k.as_str())) =>
            {
                Ok(Vec::new())
            }
            None => serde_json::from_value::<ProtoAttribute>(serde_json::Value::Object(members))
                .map(|one| vec![one])
                .map_err(|e| invalid(e.to_string())),
        },
        other => Err(invalid(format!(
            "expected a ListAttributesResponse, an array or an attribute, not {other}"
        ))),
    }
}

/// Parse platform protojson into PDP attribute definitions.
///
/// `json` is a `ListAttributesResponse` (`{"attributes": [...]}`), an array
/// of `policy.Attribute`, or a single one. An object with no `attributes`
/// member and nothing but `pagination` (`{}` when the platform has no
/// attributes, since protojson leaves out an empty list) is an empty
/// response. Inactive definitions and values are left out. See the
/// [module docs](self) for the rules.
pub fn attributes_from_protojson(json: &str) -> Result<Vec<Attribute>, PdpError> {
    let protos = catalog_entries(json)?;
    let mut out = Vec::with_capacity(protos.len());
    for p in protos {
        if let Some(a) = p.into_pdp()? {
            out.push(a);
        }
    }
    Ok(out)
}

/// Write PDP attribute definitions as a protojson `ListAttributesResponse`
/// body, which [`attributes_from_protojson`] reads back.
pub fn attributes_to_protojson(attributes: &[Attribute]) -> Result<String, PdpError> {
    #[derive(Serialize)]
    struct List {
        attributes: Vec<ProtoAttribute>,
    }
    serde_json::to_string(&List {
        attributes: attributes.iter().map(ProtoAttribute::from).collect(),
    })
    .map_err(|e| invalid(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdp::{AccessDecision, AccessPdp, Action, PdpOptions};
    use std::collections::HashMap;

    /// The platform's own ListAttributes sample
    /// (opentdf-platform service/integration/wiremock/messages/list_attributes.json).
    const PLATFORM_LIST_ATTRIBUTES: &str = r#"{
      "attributes": [
        {
          "id": "attr-1",
          "namespace": { "id": "ns-1", "name": "demo.com" },
          "name": "test",
          "rule": "ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY",
          "values": [
            { "id": "attr1-value-1", "value": "TradeSecret" },
            { "id": "attr1-value-2", "value": "Proprietary" },
            { "id": "attr1-value-3", "value": "BusinessSensitive" },
            { "id": "attr1-value-4", "value": "Open" }
          ]
        }
      ]
    }"#;

    fn as_json(attrs: &[Attribute]) -> serde_json::Value {
        serde_json::to_value(attrs).unwrap()
    }

    #[test]
    fn platform_sample_converts_and_evaluates() {
        let attrs = attributes_from_protojson(PLATFORM_LIST_ATTRIBUTES).unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0].fqn, "https://demo.com/attr/test");
        assert_eq!(attrs[0].rule, AttributeRule::Hierarchy);
        assert_eq!(
            attrs[0].values[1].fqn,
            "https://demo.com/attr/test/value/Proprietary"
        );

        let pdp = AccessPdp::new(attrs, PdpOptions::default()).unwrap();
        let mut ents = HashMap::new();
        ents.insert(
            "https://demo.com/attr/test/value/proprietary".to_string(),
            vec!["read".to_string()],
        );
        let read = Action::new("read");
        let open = ["https://demo.com/attr/test/value/open".to_string()];
        let secret = ["https://demo.com/attr/test/value/tradesecret".to_string()];
        assert_eq!(
            pdp.check(&ents, &read, &open).unwrap(),
            AccessDecision::Allow
        );
        assert!(matches!(
            pdp.check(&ents, &read, &secret).unwrap(),
            AccessDecision::Deny { .. }
        ));
    }

    #[test]
    fn round_trips_through_protojson() {
        let attrs = attributes_from_protojson(PLATFORM_LIST_ATTRIBUTES).unwrap();
        let json = attributes_to_protojson(&attrs).unwrap();
        let again = attributes_from_protojson(&json).unwrap();
        assert_eq!(as_json(&attrs), as_json(&again));
    }

    #[test]
    fn accepts_array_single_object_fqns_and_rule_numbers() {
        let one = r#"{"fqn":"https://a.com/attr/x","rule":2,
            "values":[{"fqn":"https://a.com/attr/x/value/v"}]}"#;
        let from_one = attributes_from_protojson(one).unwrap();
        assert_eq!(from_one[0].rule, AttributeRule::AnyOf);
        assert_eq!(from_one[0].values[0].fqn, "https://a.com/attr/x/value/v");
        let from_array = attributes_from_protojson(&format!("[{one}]")).unwrap();
        assert_eq!(as_json(&from_one), as_json(&from_array));
    }

    #[test]
    fn an_empty_list_response_is_an_empty_catalog() {
        // protojson leaves out an empty repeated field
        for json in [
            "{}",
            r#"{"pagination":{}}"#,
            r#"{"pagination":{"total":0}}"#,
            r#"{"attributes":[]}"#,
            r#"{"attributes":null}"#,
            "[]",
        ] {
            assert!(
                attributes_from_protojson(json).unwrap().is_empty(),
                "{json}"
            );
        }
    }

    #[test]
    fn a_malformed_list_reports_the_list_error() {
        let err = attributes_from_protojson(
            r#"{"attributes":[{"name":"a","rule":"NOT_A_RULE","namespace":{"name":"e.com"}}]}"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("NOT_A_RULE"), "{err}");
        assert!(attributes_from_protojson(r#"{"attributes":{}}"#).is_err());
        assert!(attributes_from_protojson("42").is_err());
    }

    #[test]
    fn ignores_fields_the_pdp_does_not_read() {
        let json = r#"[{"fqn":"https://a.com/attr/x","rule":"ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF",
            "grants":[{"uri":"https://kas"}],"kasKeys":[],"allowTraversal":true,
            "metadata":{"labels":{}},
            "values":[{"value":"v","subjectMappings":[{"id":"sm"}],"obligations":[]}]}]"#;
        let attrs = attributes_from_protojson(json).unwrap();
        assert_eq!(attrs[0].values[0].fqn, "https://a.com/attr/x/value/v");
    }

    #[test]
    fn unknown_or_missing_rule_fails_closed() {
        for rule in [
            r#""ATTRIBUTE_RULE_TYPE_ENUM_NEWRULE""#,
            "4",
            "-1",
            r#""HIERARCHY""#,
        ] {
            let json = format!(r#"{{"fqn":"https://a.com/attr/x","rule":{rule}}}"#);
            assert!(attributes_from_protojson(&json).is_err(), "rule {rule}");
        }
        // protojson omits the default UNSPECIFIED; AccessPdp::new refuses it
        let attrs =
            attributes_from_protojson(r#"{"fqn":"https://a.com/attr/x","values":[{"value":"v"}]}"#)
                .unwrap();
        assert_eq!(attrs[0].rule, AttributeRule::Unspecified);
        assert!(AccessPdp::new(attrs, PdpOptions::default()).is_err());
    }

    #[test]
    fn inconsistent_or_underivable_fqns_fail_closed() {
        let cases = [
            // value fqn under another definition
            r#"{"fqn":"https://a.com/attr/x","rule":1,
                "values":[{"value":"v","fqn":"https://a.com/attr/y/value/v"}]}"#,
            // definition fqn that disagrees with namespace and name
            r#"{"fqn":"https://a.com/attr/x","namespace":{"name":"b.com"},"name":"x","rule":1}"#,
            // nothing to derive an fqn from
            r#"{"name":"x","rule":1}"#,
            r#"{"fqn":"https://a.com/attr/x","rule":1,"values":[{"id":"v1"}]}"#,
            // a name that would add a path segment
            r#"{"namespace":{"name":"a.com"},"name":"x/value/y","rule":1}"#,
            r#"{"fqn":"https://a.com/attr/x","rule":1,"values":[{"value":"v/w"}]}"#,
        ];
        for json in cases {
            assert!(attributes_from_protojson(json).is_err(), "{json}");
        }
        // Case differences are not inconsistencies: the PDP folds ASCII case
        let ok = r#"{"fqn":"https://A.com/attr/X","namespace":{"name":"a.com"},"name":"x",
            "rule":1,"values":[{"value":"V","fqn":"https://a.com/attr/x/value/v"}]}"#;
        assert!(attributes_from_protojson(ok).is_ok());
    }

    #[test]
    fn inactive_definitions_and_values_are_left_out() {
        let json = r#"[
            {"fqn":"https://a.com/attr/x","rule":1,"active":false,
             "values":[{"value":"v"}]},
            {"fqn":"https://a.com/attr/y","rule":3,"active":true,
             "values":[{"value":"hi","active":false},{"value":"lo"}]}
        ]"#;
        let attrs = attributes_from_protojson(json).unwrap();
        assert_eq!(attrs.len(), 1);
        assert_eq!(attrs[0].fqn, "https://a.com/attr/y");
        assert_eq!(attrs[0].values.len(), 1);
        assert_eq!(attrs[0].values[0].value, "lo");
    }

    #[test]
    fn namespace_fqn_is_used_when_present() {
        let json = r#"{"namespace":{"fqn":"https://a.com"},"name":"x","rule":1,
            "values":[{"value":"v"}]}"#;
        let attrs = attributes_from_protojson(json).unwrap();
        assert_eq!(attrs[0].values[0].fqn, "https://a.com/attr/x/value/v");
    }
}
