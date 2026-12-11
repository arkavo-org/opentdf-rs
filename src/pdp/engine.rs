//! The focused ALLOW/DENY Access PDP.
//!
//! The PDP holds attribute definitions and evaluates the
//! attribute-definition rule (ALL_OF / ANY_OF / HIERARCHY) **locally in the
//! SDK** against entitlements the PEP extracts from an access token. There
//! is no subject-mapping resolution and no entity-property handling — both
//! belong on the platform's entitlement service so identity-to-attribute
//! mappings (which carry sensitive selectors) never ship to the PEP.

use std::collections::{HashMap, HashSet};

use thiserror::Error;

use super::types::{AccessDecision, Action, Attribute, AttributeRule, EntitlementFailure};
use super::validators::validate_attribute;

/// Map from attribute value FQN to the action names the entity is entitled
/// to perform on that value. Typically built by the PEP from its
/// access-token claims (e.g. flattening an RFC 9396 `authorization_details`
/// grant set into per-FQN action lists).
pub type Entitlements = HashMap<String, Vec<String>>;

/// [`Entitlements`] normalized the way [`AccessPdp::check`] reads them: keys
/// ASCII-lowercased, and the actions of keys that differ only in ASCII case
/// merged.
///
/// `check` builds one of these on every call. A PEP that evaluates several
/// requests for the same caller can build it once and call
/// [`AccessPdp::check_normalized`] instead; the decision is the same.
///
/// ```
/// use std::collections::HashMap;
/// use opentdf::pdp::NormalizedEntitlements;
///
/// let mut raw = HashMap::new();
/// raw.insert("https://ACME.com/attr/c/value/A".to_string(), vec!["read".to_string()]);
/// raw.insert("https://acme.com/attr/c/value/a".to_string(), vec!["write".to_string()]);
/// let normalized = NormalizedEntitlements::from(&raw);
/// assert_eq!(normalized.len(), 1);
/// ```
#[derive(Debug, Clone, Default)]
pub struct NormalizedEntitlements(HashMap<String, Vec<String>>);

impl NormalizedEntitlements {
    fn insert(&mut self, key: &str, actions: impl IntoIterator<Item = String>) {
        self.0
            .entry(key.to_ascii_lowercase())
            .or_default()
            .extend(actions);
    }

    /// Number of distinct value FQNs after normalization.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether no value FQN carries any entitlement entry.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<&Entitlements> for NormalizedEntitlements {
    fn from(entitlements: &Entitlements) -> Self {
        let mut normalized = Self(HashMap::with_capacity(entitlements.len()));
        for (k, v) in entitlements {
            normalized.insert(k, v.iter().cloned());
        }
        normalized
    }
}

impl From<Entitlements> for NormalizedEntitlements {
    fn from(entitlements: Entitlements) -> Self {
        let mut normalized = Self(HashMap::with_capacity(entitlements.len()));
        for (k, v) in entitlements {
            normalized.insert(&k, v);
        }
        normalized
    }
}

/// Errors returned while building a PDP or evaluating a request.
#[derive(Debug, Error)]
pub enum PdpError {
    #[error("invalid attribute definition: {0}")]
    InvalidAttributeDefinition(String),
    #[error("invalid action: {0}")]
    InvalidAction(String),
    #[error("invalid resource: {0}")]
    InvalidResource(String),
    #[error("attribute rule unspecified: {0}")]
    UnspecifiedRule(String),
}

/// Tunables for the PDP. Reserved for future options; currently empty.
#[derive(Debug, Clone, Copy, Default)]
pub struct PdpOptions {
    #[doc(hidden)]
    pub _reserved: (),
}

/// Indexed in-memory policy. Build once with the attribute definitions the
/// PEP cares about, then call [`check`](Self::check) per request.
#[derive(Debug)]
pub struct AccessPdp {
    /// All attribute definitions, keyed by definition FQN.
    attributes_by_def_fqn: HashMap<String, Attribute>,
    /// Parent-definition FQN for each known value FQN (used to group resource
    /// FQNs and to detect unknown value FQNs at check time).
    parent_def_by_value_fqn: HashMap<String, String>,
}

impl AccessPdp {
    /// Build a PDP from the set of attribute definitions. May be empty
    /// (the resulting PDP denies every request — no known value FQNs).
    ///
    /// Attribute and value FQNs are normalized to ASCII lowercase at index
    /// time. `check()` lowercases its inputs to match, so subject-mapping
    /// authors and entitlement-token producers can pass FQNs in any case.
    ///
    /// Returns [`PdpError::InvalidAttributeDefinition`] unless, after
    /// lowercasing:
    ///
    /// - every definition FQN is non-empty and no two are equal;
    /// - every value FQN is `<definition FQN>/value/<name>`, where `name` is
    ///   non-empty and does not contain `/value/`;
    /// - no value FQN appears twice, in one definition or across definitions;
    /// - no definition has the `Unspecified` rule.
    pub fn new(attributes: Vec<Attribute>, _opts: PdpOptions) -> Result<Self, PdpError> {
        let mut attributes_by_def_fqn = HashMap::new();
        let mut parent_def_by_value_fqn = HashMap::new();

        for mut attr in attributes {
            // Normalize before validation so the structural checks
            // (notably the value-FQN prefix check) operate on a single
            // canonical form.
            attr.fqn = attr.fqn.to_ascii_lowercase();
            for v in &mut attr.values {
                v.fqn = v.fqn.to_ascii_lowercase();
            }
            validate_attribute(&attr)?;
            if attributes_by_def_fqn.contains_key(&attr.fqn) {
                return Err(PdpError::InvalidAttributeDefinition(format!(
                    "duplicate attribute definition FQN {}",
                    attr.fqn
                )));
            }
            for v in &attr.values {
                if parent_def_by_value_fqn.contains_key(&v.fqn) {
                    return Err(PdpError::InvalidAttributeDefinition(format!(
                        "value FQN {} belongs to multiple attribute definitions",
                        v.fqn
                    )));
                }
            }
            for v in &attr.values {
                parent_def_by_value_fqn.insert(v.fqn.clone(), attr.fqn.clone());
            }
            attributes_by_def_fqn.insert(attr.fqn.clone(), attr);
        }

        Ok(Self {
            attributes_by_def_fqn,
            parent_def_by_value_fqn,
        })
    }

    /// Decide whether the caller — represented by `entitlements` extracted
    /// from their access token — may perform `action` on a resource described
    /// by `resource_attribute_value_fqns`.
    ///
    /// `entitlements` maps each entitled attribute value FQN to the action
    /// names allowed on that value. The map is typically derived from the
    /// access token's `authorization_details` (or equivalent) claim by the
    /// PEP; the PDP performs no token parsing of its own.
    ///
    /// The decision is `Allow` iff every attribute definition referenced by
    /// the resource passes its rule:
    ///
    /// - `AllOf`: the entity holds the action on **every** referenced value.
    /// - `AnyOf`: the entity holds the action on **at least one** referenced value.
    /// - `Hierarchy`: the entity holds the action on the highest referenced
    ///   value or any value above it in the definition's ordered list.
    ///
    /// Unknown value FQNs produce a `Deny` that lists only the unknown FQNs.
    /// Otherwise each failure names a referenced value the entity lacks the
    /// action on. Failure order is unspecified. Action and FQN matching are
    /// ASCII case-insensitive.
    ///
    /// Errors only on an empty action name ([`PdpError::InvalidAction`],
    /// checked first) or an empty resource list
    /// ([`PdpError::InvalidResource`]). [`new`](Self::new) rejects
    /// `Unspecified` rules, so `check` never returns
    /// [`PdpError::UnspecifiedRule`].
    ///
    /// To evaluate several requests against the same entitlements, normalize
    /// them once and call [`check_normalized`](Self::check_normalized).
    pub fn check(
        &self,
        entitlements: &Entitlements,
        action: &Action,
        resource_attribute_value_fqns: &[String],
    ) -> Result<AccessDecision, PdpError> {
        self.check_normalized(
            &NormalizedEntitlements::from(entitlements),
            action,
            resource_attribute_value_fqns,
        )
    }

    /// [`check`](Self::check) with entitlements the caller normalized once.
    /// Same decision, failures and errors as `check` on the original map.
    pub fn check_normalized(
        &self,
        entitlements: &NormalizedEntitlements,
        action: &Action,
        resource_attribute_value_fqns: &[String],
    ) -> Result<AccessDecision, PdpError> {
        if action.name.is_empty() {
            return Err(PdpError::InvalidAction("action name required".into()));
        }
        if resource_attribute_value_fqns.is_empty() {
            return Err(PdpError::InvalidResource(
                "at least one attribute value FQN required".into(),
            ));
        }

        let normalized_entitlements = &entitlements.0;

        // Normalize resource FQNs and partition into known / unknown.
        let mut value_fqns: Vec<String> = Vec::with_capacity(resource_attribute_value_fqns.len());
        let mut missing: Vec<String> = Vec::new();
        for raw in resource_attribute_value_fqns {
            let normalized = raw.to_ascii_lowercase();
            if !self.parent_def_by_value_fqn.contains_key(&normalized) {
                missing.push(normalized);
            } else {
                value_fqns.push(normalized);
            }
        }
        if !missing.is_empty() {
            return Ok(AccessDecision::Deny {
                failures: missing
                    .into_iter()
                    .map(|fqn| EntitlementFailure {
                        attribute_value_fqn: fqn,
                        action_name: action.name.clone(),
                    })
                    .collect(),
            });
        }

        // Group resource value FQNs by parent attribute definition.
        let mut by_def: HashMap<String, Vec<String>> = HashMap::new();
        for fqn in &value_fqns {
            let parent_fqn = self
                .parent_def_by_value_fqn
                .get(fqn)
                .expect("checked above")
                .clone();
            by_def.entry(parent_fqn).or_default().push(fqn.clone());
        }

        // Evaluate each definition's rule. The resource passes iff every rule passes.
        let mut all_failures: Vec<EntitlementFailure> = Vec::new();
        for (def_fqn, fqns) in by_def {
            let definition = self
                .attributes_by_def_fqn
                .get(&def_fqn)
                .expect("populated alongside parent_def_by_value_fqn");
            let failures = match definition.rule {
                AttributeRule::AllOf => all_of_rule(normalized_entitlements, action, &fqns),
                AttributeRule::AnyOf => any_of_rule(normalized_entitlements, action, &fqns),
                AttributeRule::Hierarchy => {
                    hierarchy_rule(normalized_entitlements, action, &fqns, definition)
                }
                AttributeRule::Unspecified => {
                    return Err(PdpError::UnspecifiedRule(def_fqn));
                }
            };
            all_failures.extend(failures);
        }

        if all_failures.is_empty() {
            Ok(AccessDecision::Allow)
        } else {
            Ok(AccessDecision::Deny {
                failures: all_failures,
            })
        }
    }
}

fn value_has_action(entitlements: &Entitlements, value_fqn: &str, action: &Action) -> bool {
    entitlements
        .get(value_fqn)
        .map(|acts| acts.iter().any(|a| a.eq_ignore_ascii_case(&action.name)))
        .unwrap_or(false)
}

fn all_of_rule(
    entitlements: &Entitlements,
    action: &Action,
    resource_value_fqns: &[String],
) -> Vec<EntitlementFailure> {
    let mut failures = Vec::new();
    for fqn in resource_value_fqns {
        if !value_has_action(entitlements, fqn, action) {
            failures.push(EntitlementFailure {
                attribute_value_fqn: fqn.clone(),
                action_name: action.name.clone(),
            });
        }
    }
    failures
}

fn any_of_rule(
    entitlements: &Entitlements,
    action: &Action,
    resource_value_fqns: &[String],
) -> Vec<EntitlementFailure> {
    if resource_value_fqns.is_empty() {
        return Vec::new();
    }
    let mut failures = Vec::new();
    let mut any_match = false;
    for fqn in resource_value_fqns {
        if value_has_action(entitlements, fqn, action) {
            any_match = true;
        } else {
            failures.push(EntitlementFailure {
                attribute_value_fqn: fqn.clone(),
                action_name: action.name.clone(),
            });
        }
    }
    if any_match { Vec::new() } else { failures }
}

fn hierarchy_rule(
    entitlements: &Entitlements,
    action: &Action,
    resource_value_fqns: &[String],
    definition: &Attribute,
) -> Vec<EntitlementFailure> {
    if resource_value_fqns.is_empty() {
        return Vec::new();
    }
    let value_index: HashMap<&str, usize> = definition
        .values
        .iter()
        .enumerate()
        .map(|(i, v)| (v.fqn.as_str(), i))
        .collect();

    // Find the lowest-indexed (highest-hierarchy) resource value.
    // Fail closed if any resource value is absent from the active definition.
    let mut lowest_idx: Option<usize> = None;
    for fqn in resource_value_fqns {
        let Some(&i) = value_index.get(fqn.as_str()) else {
            return resource_value_fqns
                .iter()
                .map(|fqn| EntitlementFailure {
                    attribute_value_fqn: fqn.clone(),
                    action_name: action.name.clone(),
                })
                .collect();
        };
        lowest_idx = Some(match lowest_idx {
            Some(cur) => cur.min(i),
            None => i,
        });
    }
    let Some(lowest_idx) = lowest_idx else {
        return Vec::new();
    };
    // Any entitled FQN at or above that level with the right action satisfies.
    let mut seen: HashSet<&str> = HashSet::new();
    for entitled_fqn in entitlements.keys() {
        if !seen.insert(entitled_fqn.as_str()) {
            continue;
        }
        if let Some(&i) = value_index.get(entitled_fqn.as_str())
            && i <= lowest_idx
            && value_has_action(entitlements, entitled_fqn, action)
        {
            return Vec::new();
        }
    }
    // No satisfying entitlement — report the resource values the entity lacks the
    // action on, as the Go reference does. The highest resource value is always one
    // of them, so the list is never empty.
    resource_value_fqns
        .iter()
        .filter(|fqn| !value_has_action(entitlements, fqn, action))
        .map(|fqn| EntitlementFailure {
            attribute_value_fqn: fqn.clone(),
            action_name: action.name.clone(),
        })
        .collect()
}
