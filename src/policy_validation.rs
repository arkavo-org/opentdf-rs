//! Checks a policy before it is written into a TDF.
//!
//! The encrypt builders serialize the [`Policy`] once, check that JSON with a
//! [`PolicyValidator`], and bind and store exactly the bytes they checked. The
//! default, [`StandardPolicyValidator`], accepts the standard OpenTDF policy a
//! platform KAS reads. A deployment with its own policy format passes its own
//! validator, or [`PermissivePolicyValidator`], to the builder's
//! `policy_validator` method.
//!
//! Reading is not checked: TDFs written by other SDKs and earlier versions of
//! this crate still open.

use std::fmt;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};

use crate::fqn::AttributeFqn;
use crate::policy::{Policy, PolicyError, ValidationError, ValidationErrorType};

/// Decides whether a serialized policy may be written into a TDF.
///
/// `policy_json` is the exact JSON the TDF will carry and its policy binding
/// will cover. Return [`PolicyError::ValidationFailed`] (or another
/// `PolicyError`) to refuse it.
pub trait PolicyValidator: fmt::Debug + Send + Sync {
    fn validate(&self, policy_json: &str) -> Result<(), PolicyError>;
}

/// The standard OpenTDF policy, as the OpenTDF specification defines it and a
/// platform KAS reads it. The default for every encrypt builder.
///
/// It refuses:
///
/// - JSON that is not an object, or has data after it;
/// - an object, at any depth, that repeats a member name (after unescaping);
/// - a member that names a policy field only when case is ignored, as Go's
///   `encoding/json` matches names (`Uuid`, `DataAttributes`, `KASURL`, and
///   Unicode folds such as `di\u{17F}\u{17F}em`);
/// - an entry with both `kasUrl` and `kasURL`, the two spellings of one
///   field that Go would decode into it;
/// - a `uuid` that is missing or not in the hyphenated 8-4-4-4-12 form;
/// - a missing `body`, or a `body.dataAttributes` that is not an array (or
///   `null`, which Go and this crate write for an empty list);
/// - a `dissem` that is not an array of strings;
/// - a `dataAttributes` entry that is not `{"attribute": "<value FQN>", ...}`,
///   or whose known members have the wrong type.
///
/// The first four rules match the Arkavo platform KAS's strict policy
/// decoding (opentdf-platform #90 and #96), and the `uuid` form its rewrap
/// check (#89). Members that are not policy fields are allowed at every level:
/// they are the extension point for deployment-defined markers.
#[derive(Debug, Clone, Copy, Default)]
pub struct StandardPolicyValidator;

/// Accepts any JSON object. For policies a deployment defines itself, such as
/// this crate's operator and logical conditions, which a platform KAS cannot
/// read.
#[derive(Debug, Clone, Copy, Default)]
pub struct PermissivePolicyValidator;

impl PolicyValidator for PermissivePolicyValidator {
    fn validate(&self, policy_json: &str) -> Result<(), PolicyError> {
        match serde_json::from_str::<serde_json::Value>(policy_json)? {
            serde_json::Value::Object(_) => Ok(()),
            _ => Err(failed(vec![error(
                "policy",
                ValidationErrorType::InvalidFormat,
                "policy is not a JSON object",
            )])),
        }
    }
}

impl PolicyValidator for StandardPolicyValidator {
    fn validate(&self, policy_json: &str) -> Result<(), PolicyError> {
        let root = parse(policy_json)?;
        let mut errors = check_strict(&root);
        check_standard_shape(&root, &mut errors);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(failed(errors))
        }
    }
}

/// Serialize `policy` for a TDF and check it with `validator`. The returned
/// string is what the TDF stores and binds.
pub(crate) fn policy_json_for_tdf(
    policy: &Policy,
    validator: &dyn PolicyValidator,
) -> Result<String, PolicyError> {
    let json = policy.to_json()?;
    validator.validate(&json)?;
    Ok(json)
}

/// One message per problem in `e`, for error types that carry strings.
pub(crate) fn error_messages(e: &PolicyError) -> Vec<String> {
    match e {
        PolicyError::ValidationFailed(errors) => errors.iter().map(ToString::to_string).collect(),
        other => vec![other.to_string()],
    }
}

// ------------------------------------------------------------------ parsing

/// JSON with member order and repeats kept, which `serde_json::Value` loses.
#[derive(Debug)]
enum Node {
    Object(Vec<(String, Node)>),
    Array(Vec<Node>),
    String(String),
    Bool,
    Number,
    Null,
}

impl Node {
    fn kind(&self) -> &'static str {
        match self {
            Node::Object(_) => "an object",
            Node::Array(_) => "an array",
            Node::String(_) => "a string",
            Node::Bool => "a boolean",
            Node::Number => "a number",
            Node::Null => "null",
        }
    }

    fn member(&self, name: &str) -> Option<&Node> {
        match self {
            Node::Object(members) => members.iter().find(|(k, _)| k == name).map(|(_, v)| v),
            _ => None,
        }
    }
}

struct NodeVisitor;

impl<'de> Visitor<'de> for NodeVisitor {
    type Value = Node;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, _: bool) -> Result<Node, E> {
        Ok(Node::Bool)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Node, E> {
        Ok(Node::Number)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Node, E> {
        Ok(Node::Number)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Node, E> {
        Ok(Node::Number)
    }
    fn visit_str<E>(self, v: &str) -> Result<Node, E> {
        Ok(Node::String(v.to_string()))
    }
    fn visit_string<E>(self, v: String) -> Result<Node, E> {
        Ok(Node::String(v))
    }
    fn visit_unit<E>(self) -> Result<Node, E> {
        Ok(Node::Null)
    }
    fn visit_none<E>(self) -> Result<Node, E> {
        Ok(Node::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(NodeSeed)? {
            items.push(item);
        }
        Ok(Node::Array(items))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
        let mut members = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            members.push((key, map.next_value_seed(NodeSeed)?));
        }
        Ok(Node::Object(members))
    }
}

struct NodeSeed;

impl<'de> de::DeserializeSeed<'de> for NodeSeed {
    type Value = Node;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Node, D::Error> {
        d.deserialize_any(NodeVisitor)
    }
}

fn parse(json: &str) -> Result<Node, PolicyError> {
    let mut de = serde_json::Deserializer::from_str(json);
    let node = de.deserialize_any(NodeVisitor)?;
    de.end()?;
    Ok(node)
}

// ------------------------------------------------------------------- checks

fn error(
    field: &str,
    error_type: ValidationErrorType,
    message: impl Into<String>,
) -> ValidationError {
    ValidationError {
        field: field.to_string(),
        error_type,
        message: message.into(),
        suggestion: None,
    }
}

fn failed(errors: Vec<ValidationError>) -> PolicyError {
    PolicyError::ValidationFailed(errors)
}

/// Field names Go decodes at each level of a policy: the KAS's
/// (`service/kas/access`) and the Go SDK's (`sdk/manifest.go`, which writes
/// `kasURL` and `isDefault`).
const TOP_FIELDS: &[&str] = &["uuid", "body"];
const BODY_FIELDS: &[&str] = &["dataAttributes", "dissem"];
/// Members of this crate's operator and logical conditions. In an entry
/// whose `attribute` is an FQN string they would change nothing, so they are
/// refused rather than kept as extension members.
pub(crate) const CONDITION_MEMBERS: &[&str] = &["operator", "value", "type", "conditions"];

/// `kasUrl` is the KAS's name for its field and `kasURL` the Go SDK's; the KAS
/// accepts either (opentdf-platform #96).
const ENTRY_FIELDS: &[&str] = &[
    "attribute",
    "displayName",
    "isDefault",
    "pubKey",
    "kasUrl",
    "kasURL",
    "tdf_spec_version",
];

/// Whether `name` equals the ASCII field name `field` under Go's
/// `strings.EqualFold` (Unicode simple case folding). Besides ASCII case,
/// the only characters that fold onto ASCII letters are U+017F (long s, with
/// `s`) and U+212A (Kelvin sign, with `k`).
fn go_equal_fold(name: &str, field: &str) -> bool {
    let mut f = field.bytes();
    for c in name.chars() {
        let Some(b) = f.next() else { return false };
        let b = b.to_ascii_lowercase();
        let same = match c {
            '\u{17F}' => b == b's',
            '\u{212A}' => b == b'k',
            c if c.is_ascii() => c.to_ascii_lowercase() as u8 == b,
            _ => false,
        };
        if !same {
            return false;
        }
    }
    f.next().is_none()
}

/// The platform KAS's strict-JSON rules: the root is an object, no object
/// repeats a member, members Go decodes into a field are spelled exactly as
/// one of that field's names, and no object gives a field twice.
fn check_strict(root: &Node) -> Vec<ValidationError> {
    let mut errors = Vec::new();
    if !matches!(root, Node::Object(_)) {
        errors.push(error(
            "policy",
            ValidationErrorType::InvalidFormat,
            format!("policy must be a JSON object, not {}", root.kind()),
        ));
        return errors;
    }
    // (node, path, fields Go decodes at this node)
    let mut stack: Vec<(&Node, String, &[&str])> = vec![(root, String::new(), TOP_FIELDS)];
    while let Some((node, path, fields)) = stack.pop() {
        match node {
            Node::Object(members) => {
                let mut seen = std::collections::HashSet::new();
                // Fields given, by lower-case name: Go decodes kasUrl and
                // kasURL into one field, so an object may use either, not both
                let mut given = std::collections::HashSet::new();
                for (name, value) in members {
                    let at = if path.is_empty() {
                        name.clone()
                    } else {
                        format!("{path}.{name}")
                    };
                    if !seen.insert(name.as_str()) {
                        errors.push(error(
                            &at,
                            ValidationErrorType::InvalidFormat,
                            format!("member {name:?} is repeated"),
                        ));
                    } else if fields.contains(&name.as_str())
                        // Field names are ASCII, so this folds them as Go does
                        && !given.insert(name.to_ascii_lowercase())
                    {
                        errors.push(error(
                            &at,
                            ValidationErrorType::InvalidFormat,
                            format!("member {name:?} gives a field another member already gave"),
                        ));
                    }
                    if !fields.contains(&name.as_str())
                        && let Some(field) = fields.iter().find(|f| go_equal_fold(name, f))
                    {
                        errors.push(ValidationError {
                            suggestion: Some(format!("spell it {field:?}")),
                            ..error(
                                &at,
                                ValidationErrorType::InvalidFormat,
                                format!(
                                    "member {name:?} matches field {field:?} only ignoring case"
                                ),
                            )
                        });
                    }
                    let child_fields: &[&str] = match (fields, name.as_str()) {
                        (f, "body") if std::ptr::eq(f, TOP_FIELDS) => BODY_FIELDS,
                        (f, "dataAttributes") if std::ptr::eq(f, BODY_FIELDS) => ENTRY_FIELDS,
                        _ => &[],
                    };
                    stack.push((value, at, child_fields));
                }
            }
            Node::Array(items) => {
                for (i, item) in items.iter().enumerate() {
                    // Array elements are decoded with the array field's shape
                    stack.push((item, format!("{path}[{i}]"), fields));
                }
            }
            _ => {}
        }
    }
    errors
}

fn is_hyphenated_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// The OpenTDF specification's policy shape.
fn check_standard_shape(root: &Node, errors: &mut Vec<ValidationError>) {
    match root.member("uuid") {
        Some(Node::String(u)) if is_hyphenated_uuid(u) => {}
        Some(Node::String(u)) => errors.push(error(
            "uuid",
            ValidationErrorType::InvalidUuid,
            format!("uuid {u:?} is not a hyphenated 8-4-4-4-12 UUID"),
        )),
        Some(other) => errors.push(error(
            "uuid",
            ValidationErrorType::InvalidUuid,
            format!("uuid must be a string, not {}", other.kind()),
        )),
        None => errors.push(error(
            "uuid",
            ValidationErrorType::Required,
            "uuid is required",
        )),
    }

    let body = match root.member("body") {
        Some(body @ Node::Object(_)) => body,
        Some(other) => {
            errors.push(error(
                "body",
                ValidationErrorType::InvalidFormat,
                format!("body must be an object, not {}", other.kind()),
            ));
            return;
        }
        None => {
            errors.push(error(
                "body",
                ValidationErrorType::Required,
                "body is required",
            ));
            return;
        }
    };

    match body.member("dissem") {
        None | Some(Node::Null) => {}
        Some(Node::Array(items)) => {
            for (i, item) in items.iter().enumerate() {
                if !matches!(item, Node::String(_)) {
                    errors.push(error(
                        &format!("body.dissem[{i}]"),
                        ValidationErrorType::InvalidFormat,
                        format!("dissem entries must be strings, not {}", item.kind()),
                    ));
                }
            }
        }
        Some(other) => errors.push(error(
            "body.dissem",
            ValidationErrorType::InvalidFormat,
            format!("dissem must be an array, not {}", other.kind()),
        )),
    }

    let entries = match body.member("dataAttributes") {
        Some(Node::Null) => return,
        Some(Node::Array(items)) => items,
        Some(other) => {
            errors.push(error(
                "body.dataAttributes",
                ValidationErrorType::InvalidFormat,
                format!("dataAttributes must be an array, not {}", other.kind()),
            ));
            return;
        }
        None => {
            errors.push(error(
                "body.dataAttributes",
                ValidationErrorType::Required,
                "dataAttributes is required",
            ));
            return;
        }
    };

    for (i, entry) in entries.iter().enumerate() {
        let at = format!("body.dataAttributes[{i}]");
        check_entry(entry, &at, errors);
    }
}

fn check_entry(entry: &Node, at: &str, errors: &mut Vec<ValidationError>) {
    let Node::Object(members) = entry else {
        errors.push(error(
            at,
            ValidationErrorType::InvalidFormat,
            format!("a data attribute must be an object, not {}", entry.kind()),
        ));
        return;
    };
    match entry.member("attribute") {
        Some(Node::String(fqn)) => {
            let is_value_fqn = AttributeFqn::parse(fqn)
                .map(|p| p.get_value().is_some())
                .unwrap_or(false);
            if !is_value_fqn {
                errors.push(ValidationError {
                    suggestion: Some(
                        "use https://<namespace>/attr/<name>/value/<value>".to_string(),
                    ),
                    ..error(
                        &format!("{at}.attribute"),
                        ValidationErrorType::FqnParseError,
                        format!("{fqn:?} is not an attribute value FQN"),
                    )
                });
            }
        }
        Some(Node::Object(_)) => errors.push(ValidationError {
            suggestion: Some(
                "write it with PolicyBuilder::attribute_fqn, or pass another PolicyValidator \
                 to keep this crate's conditions"
                    .to_string(),
            ),
            ..error(
                &format!("{at}.attribute"),
                ValidationErrorType::InvalidFormat,
                "an operator condition is not a standard OpenTDF data attribute",
            )
        }),
        Some(other) => errors.push(error(
            &format!("{at}.attribute"),
            ValidationErrorType::InvalidFormat,
            format!("attribute must be a value FQN string, not {}", other.kind()),
        )),
        None => errors.push(ValidationError {
            suggestion: Some(
                "logical conditions (AND/OR/NOT) need another PolicyValidator".to_string(),
            ),
            ..error(
                &format!("{at}.attribute"),
                ValidationErrorType::Required,
                "a data attribute needs an attribute value FQN",
            )
        }),
    }
    for (name, value) in members {
        if CONDITION_MEMBERS.contains(&name.as_str()) {
            // An entry naming an FQN is an equality test; an operator beside
            // it would be silently ignored, so it is refused.
            errors.push(ValidationError {
                suggestion: Some(
                    "a standard entry names one attribute value FQN; pass another \
                     PolicyValidator to keep this crate's conditions"
                        .to_string(),
                ),
                ..error(
                    &format!("{at}.{name}"),
                    ValidationErrorType::InvalidFormat,
                    format!("{name} is a condition member, not part of a standard data attribute"),
                )
            });
            continue;
        }
        let ok = match name.as_str() {
            "displayName" | "kasUrl" | "kasURL" | "tdf_spec_version" => {
                matches!(value, Node::String(_))
            }
            "isDefault" => matches!(value, Node::Bool),
            _ => true,
        };
        if !ok {
            errors.push(error(
                &format!("{at}.{name}"),
                ValidationErrorType::InvalidFormat,
                format!("{name} must not be {}", value.kind()),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{AttributeCondition, AttributeIdentifier, AttributePolicy, PolicyBuilder};

    const U: &str = "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b";

    fn strict(json: &str) -> Result<(), String> {
        let root = parse(json).map_err(|e| e.to_string())?;
        let errors = check_strict(&root);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(format!("{errors:?}"))
        }
    }

    fn standard(json: &str) -> Result<(), PolicyError> {
        StandardPolicyValidator.validate(json)
    }

    /// opentdf-platform service/kas/access/policy_strict_test.go,
    /// TestDecodePolicy_StrictJSON_Refused
    #[test]
    fn strict_rules_refuse_what_the_platform_kas_refuses() {
        let u = format!("\"{U}\"");
        let attr = r#"{"attribute":"https://e.example/attr/a/value/b"}"#;
        let refused = [
            "null".to_string(),
            "[]".to_string(),
            "\"x\"".to_string(),
            "7".to_string(),
            "true".to_string(),
            format!(r#"[{{"uuid":{u}}}]"#),
            format!(r#"{{"uuid":{u},"uuid":{u}}}"#),
            format!(r#"{{"uuid":{u},"body":{{"dataAttributes":[{attr}],"dataAttributes":[]}}}}"#),
            format!(
                r#"{{"uuid":{u},"body":{{"dataAttributes":[{{"attribute":"a","attribute":"b"}}]}}}}"#
            ),
            format!(r#"{{"uuid":{u},"x":{{"y":[{{"z":{{"k":1,"k":2}}}}]}}}}"#),
            format!(r#"{{"uuid":{u},"uuid":{u}}}"#),
            format!(r#"{{"Uuid":{u}}}"#),
            format!(r#"{{"uuid":{u},"UUID":{u}}}"#),
            format!(r#"{{"uuid":{u},"Body":{{}}}}"#),
            format!(r#"{{"uuid":{u},"body":{{"DataAttributes":[]}}}}"#),
            format!(r#"{{"uuid":{u},"body":{{"Dissem":[]}}}}"#),
            format!(r#"{{"uuid":{u},"body":{{"dataAttributes":[{{"Attribute":"a"}}]}}}}"#),
            format!(
                r#"{{"uuid":{u},"body":{{"dataAttributes":[{{"attribute":"a","KASURL":"x"}}]}}}}"#
            ),
            format!(r#"{{"uuid":{u},"body":{{"dataAttributeſ":[]}}}}"#),
            format!(r#"{{"uuid":{u},"body":{{"diſſem":[]}}}}"#),
            format!(
                r#"{{"uuid":{u},"body":{{"dataAttributes":[{{"attribute":"a","pubKey":"x"}}]}}}}"#
            ),
            // kasUrl and kasURL are two spellings of one Go field: either, not both
            format!(
                r#"{{"uuid":{u},"body":{{"dataAttributes":[{{"attribute":"a","kasUrl":"x","kasURL":"y"}}]}}}}"#
            ),
            format!(
                r#"{{"uuid":{u},"body":{{"dataAttributes":[{{"attribute":"a","kasURL":"x","kasUrl":"y"}}]}}}}"#
            ),
            format!(
                r#"{{"uuid":{u},"body":{{"dataAttributes":[{{"attribute":"a","kasURL":"x","kasURL":"y"}}]}}}}"#
            ),
            format!(
                r#"{{"uuid":{u},"body":{{"dataAttributes":[{{"attribute":"a","kasUrl":"x","kas\u0055RL":"y"}}]}}}}"#
            ),
            format!(
                r#"{{"uuid":{u},"body":{{"dataAttributes":[{{"attribute":"a","kasurl":"x"}}]}}}}"#
            ),
            format!(
                r#"{{"uuid":{u},"body":{{"dataAttributes":[{{"attribute":"a","\u212AasURL":"x"}}]}}}}"#
            ),
            format!(
                r#"{{"uuid":{u},"body":{{"dataAttributes":[{{"attribute":"a","ka\u017fURL":"x"}}]}}}}"#
            ),
            // Not JSON at all
            String::new(),
            format!(r#"{{"uuid":{u}}} {{}}"#),
            r#"{"uuid":"#.to_string(),
        ];
        for bad in &refused {
            assert!(strict(bad).is_err(), "strict rules accepted {bad}");
            assert!(standard(bad).is_err(), "standard validator accepted {bad}");
        }
    }

    /// opentdf-platform service/kas/access/policy_strict_test.go,
    /// TestDecodePolicy_StrictJSON_Accepted
    #[test]
    fn strict_rules_accept_what_the_platform_kas_accepts() {
        let u = format!("\"{U}\"");
        let accepted = [
            format!(
                r#"{{"uuid":{u},"body":{{"dataAttributes":[{{"attribute":"https://e.example/attr/a/value/b","displayName":"b","kasUrl":"https://k.example","pubKey":"p","tdf_spec_version":"4.3.0"}}],"dissem":["a@e.example"]}}}}"#
            ),
            format!(
                r#"{{"uuid":{u},"arkavo:components":[{{"id":"video","ID":"x"}}],"body":{{"dataAttributes":[],"dissem":[],"extra":{{"a":1,"A":2}}}}}}"#
            ),
            format!(r#"{{"uuid":{u},"uuıd":"x","uuİd":"y","body":{{}}}}"#),
            // One spelling per entry, whichever it is
            format!(
                r#"{{"uuid":{u},"body":{{"dataAttributes":[{{"attribute":"https://e.example/attr/a/value/b","kasUrl":"x"}},{{"attribute":"https://e.example/attr/a/value/c","kasURL":"y"}},{{"attribute":"https://e.example/attr/a/value/d","kasURL":"z"}}],"dissem":[]}}}}"#
            ),
            // An object Go does not decode may hold both
            format!(
                r#"{{"uuid":{u},"body":{{"dataAttributes":[],"dissem":[],"extra":{{"kasUrl":"x","kasURL":"y"}}}}}}"#
            ),
            format!(
                r#"{{"uuid":{u},"n":{}1{}}}"#,
                r#"{"a":["#.repeat(50),
                "]}".repeat(50)
            ),
        ];
        for ok in &accepted {
            assert_eq!(strict(ok), Ok(()), "{ok}");
        }
        // Those that also have the standard shape pass the standard validator
        for i in [0, 1, 3, 4] {
            assert!(standard(&accepted[i]).is_ok(), "{}", accepted[i]);
        }
    }

    /// opentdf-platform service/kas/access/policy_uuid_test.go
    #[test]
    fn uuid_must_be_hyphenated() {
        let policy = |uuid: &str| {
            format!(r#"{{"uuid":"{uuid}","body":{{"dataAttributes":[],"dissem":[]}}}}"#)
        };
        for ok in [U, "3F1C9E2A-7B4D-4E8F-9A21-5C6D7E8F9A0B"] {
            assert!(standard(&policy(ok)).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "3f1c9e2a7b4d4e8f9a215c6d7e8f9a0b",
            "{3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b}",
            "urn:uuid:3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b",
            "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0g",
            "3f1c9e2a7-b4d-4e8f-9a21-5c6d7e8f9a0b",
            " 3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0",
        ] {
            assert!(standard(&policy(bad)).is_err(), "{bad:?}");
        }
        assert!(standard(r#"{"body":{"dataAttributes":[]}}"#).is_err());
    }

    #[test]
    fn go_sdk_policies_are_standard() {
        // sdk/manifest.go writes every attributeObject field, kasURL included
        let go = format!(
            r#"{{"uuid":"{U}","body":{{"dataAttributes":[{{"attribute":"https://e.example/attr/a/value/b","displayName":"","isDefault":false,"pubKey":"","kasURL":""}}],"dissem":[]}}}}"#
        );
        assert!(standard(&go).is_ok());
        let go_empty =
            format!(r#"{{"uuid":"{U}","body":{{"dataAttributes":null,"dissem":null}}}}"#);
        assert!(standard(&go_empty).is_ok());
    }

    #[test]
    fn spec_shape_is_required() {
        let with_entry = |entry: &str| {
            format!(r#"{{"uuid":"{U}","body":{{"dataAttributes":[{entry}],"dissem":[]}}}}"#)
        };
        for bad in [
            with_entry(r#"{"attribute":"https://e.example/attr/a"}"#),
            with_entry(r#"{"attribute":"not a url"}"#),
            with_entry(
                r#"{"attribute":{"namespace":"e.example","name":"a"},"operator":"equals","value":"b"}"#,
            ),
            with_entry(r#"{"type":"AND","conditions":[]}"#),
            with_entry(r#""https://e.example/attr/a/value/b""#),
            with_entry(r#"{"attribute":"https://e.example/attr/a/value/b","isDefault":"no"}"#),
            with_entry(r#"{"attribute":"https://e.example/attr/a/value/b","kasUrl":7}"#),
            format!(r#"{{"uuid":"{U}","body":{{"dissem":[]}}}}"#),
            format!(r#"{{"uuid":"{U}","body":{{"dataAttributes":{{}}}}}}"#),
            format!(r#"{{"uuid":"{U}","body":{{"dataAttributes":[],"dissem":[7]}}}}"#),
            format!(r#"{{"uuid":"{U}","body":[]}}"#),
        ] {
            assert!(standard(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn builder_output_is_standard_and_conditions_are_not() {
        let standard_policy = PolicyBuilder::new()
            .id_auto()
            .attribute_fqn("https://e.example/attr/a/value/b")
            .unwrap()
            .extension("arkavo:components", serde_json::json!([{"id": "video"}]))
            .build()
            .unwrap();
        let json = policy_json_for_tdf(&standard_policy, &StandardPolicyValidator).unwrap();
        assert!(
            json.contains(r#""dataAttributes":[{"attribute":"https://e.example/attr/a/value/b"}]"#)
        );
        assert!(json.contains(r#""arkavo:components":[{"id":"video"}]"#));

        let custom = PolicyBuilder::new()
            .id_auto()
            .attribute(AttributePolicy::Condition(AttributeCondition::present(
                AttributeIdentifier::new("e.example", "a"),
            )))
            .build()
            .unwrap();
        let refused = policy_json_for_tdf(&custom, &StandardPolicyValidator).unwrap_err();
        assert!(matches!(refused, PolicyError::ValidationFailed(_)));
        assert!(policy_json_for_tdf(&custom, &PermissivePolicyValidator).is_ok());
        assert!(PermissivePolicyValidator.validate("[]").is_err());
    }
}
