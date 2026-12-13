//! JSON-LD 1.1 to RDF (the W3C JSON-LD 1.1 Processing Algorithms: Context
//! Processing, Expansion, Node Map Generation and Deserialize JSON-LD to
//! RDF), as far as the documents we sign and check need it.
//!
//! Every feature the credentials' contexts use is the spec's algorithm, step
//! for step: protected and scoped term definitions (property-scoped, and
//! type-scoped ones that don't propagate), `@vocab`, compact IRIs, type
//! coercion, `@set`, `@list` and `@graph` containers. What they never use
//! (`@reverse`, `@nest`, `@included`, `@import`, index, language, id and
//! type maps, and `@json` values) is an error rather than a guess, and so is
//! anything the spec calls one.
//!
//! Always in safe mode, as Data Integrity verifiers run it: what the
//! algorithm would silently drop or keep relative (an undefined term, a
//! relative `@id` or `@type`, a free-floating value, a lone `@id`) is an
//! error instead, so nothing in a signed document goes unsigned.
//!
//! An expanded map is a JSON object and an expanded list a JSON array, so
//! `{}` and `[]` stay apart.

use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

use serde_json::{Map, Value, json};

use super::{
    Error, Quad, RDF_FIRST, RDF_LANG_STRING, RDF_NIL, RDF_REST, RDF_TYPE, Result, Term, XSD_BOOLEAN, XSD_DOUBLE,
    XSD_INTEGER, XSD_STRING, contexts, is_absolute_iri,
};

/// A document nesting deeper than this is refused: ours are a few levels deep.
const MAX_DEPTH: usize = 32;

const KEYWORDS: [&str; 29] = [
    "@base",
    "@container",
    "@context",
    "@default",
    "@direction",
    "@embed",
    "@explicit",
    "@graph",
    "@id",
    "@import",
    "@included",
    "@index",
    "@json",
    "@language",
    "@list",
    "@nest",
    "@none",
    "@omitDefault",
    "@prefix",
    "@preserve",
    "@protected",
    "@propagate",
    "@requireAll",
    "@reverse",
    "@set",
    "@type",
    "@value",
    "@version",
    "@vocab",
];

fn is_keyword(value: &str) -> bool {
    KEYWORDS.contains(&value)
}

fn looks_like_keyword(value: &str) -> bool {
    value
        .strip_prefix('@')
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_alphabetic()))
}

#[derive(Debug, Clone, PartialEq)]
struct TermDefinition {
    iri: Option<String>,
    prefix: bool,
    protected: bool,
    kind: Option<String>,
    container: Vec<String>,
    /// The term's scoped context, `Some(Value::Null)` for an explicit null.
    context: Option<Value>,
    /// The term's own language and direction, `Some(None)` for an explicit null.
    #[expect(clippy::option_option, reason = "unset is not the same as set to null")]
    language: Option<Option<String>>,
    #[expect(clippy::option_option, reason = "unset is not the same as set to null")]
    direction: Option<Option<String>>,
}

impl TermDefinition {
    /// All of it but its protected flag: what a protected term must keep.
    fn same_as(&self, other: &Self) -> bool {
        Self {
            protected: false,
            ..self.clone()
        } == Self {
            protected: false,
            ..other.clone()
        }
    }
}

#[derive(Debug, Clone, Default)]
struct ActiveContext {
    terms: HashMap<String, Rc<TermDefinition>>,
    vocab: Option<String>,
    language: Option<String>,
    direction: Option<String>,
    previous: Option<Box<ActiveContext>>,
}

type Defined = HashMap<String, bool>;

/// What a term definition may hold.
const DEFINITION_KEYS: [&str; 11] = [
    "@id",
    "@reverse",
    "@container",
    "@context",
    "@direction",
    "@index",
    "@language",
    "@nest",
    "@prefix",
    "@protected",
    "@type",
];

/// The document's RDF dataset, as quads.
pub fn to_rdf(document: &Value) -> Result<Vec<Quad>> {
    let expanded = expand(document)?;
    let mut generator = NodeMapGenerator::default();
    let mut node_map: NodeMap = BTreeMap::from([("@default".to_owned(), BTreeMap::new())]);
    for element in &expanded {
        generator.generate(element, &mut node_map, "@default", None, None);
    }
    generator.quads(&node_map)
}

/// The expanded document: always a list of node objects.
pub fn expand(document: &Value) -> Result<Vec<Value>> {
    let Some(expanded) = expand_element(&ActiveContext::default(), None, document, false, 0)? else {
        return Ok(Vec::new());
    };
    match expanded {
        Value::Array(list) => Ok(list),
        Value::Object(map) => {
            // A lone top-level node holding only @graph is that graph's nodes.
            if map.len() == 1
                && let Some(Value::Array(graph)) = map.get("@graph")
            {
                return Ok(graph.clone());
            }
            Ok(vec![Value::Object(map)])
        }
        other => Ok(vec![other]),
    }
}

// ---- Context Processing ----------------------------------------------------

fn process_context(
    active: &ActiveContext,
    local: &Value,
    remote: &[&str],
    override_protected: bool,
    mut propagate: bool,
) -> Result<ActiveContext> {
    let mut result = active.clone();
    if let Value::Object(map) = local
        && let Some(value) = map.get("@propagate")
    {
        propagate = value.as_bool().ok_or_else(|| Error::new("invalid @propagate value"))?;
    }
    if !propagate && result.previous.is_none() {
        result.previous = Some(Box::new(active.clone()));
    }

    let contexts = match local {
        Value::Array(list) => list.iter().collect::<Vec<_>>(),
        other => vec![other],
    };
    for context in contexts {
        match context {
            Value::Null => {
                if !override_protected && result.terms.values().any(|definition| definition.protected) {
                    return Err(Error::new("invalid context nullification"));
                }
                let previous = result.previous.take();
                result = ActiveContext::default();
                if !propagate {
                    result.previous = Some(previous.unwrap_or_else(|| Box::new(active.clone())));
                }
            }
            Value::String(url) => {
                if remote.contains(&url.as_str()) {
                    return Err(Error::new("recursive context inclusion"));
                }
                if remote.len() >= 8 {
                    return Err(Error::new("context overflow"));
                }
                let loaded = contexts::load(url)?;
                let mut nested = remote.to_vec();
                nested.push(url);
                result = process_context(&result, loaded, &nested, override_protected, true)?;
            }
            Value::Object(context) => process_local(&mut result, context, override_protected)?,
            _ => return Err(Error::new("invalid local context")),
        }
    }
    Ok(result)
}

fn process_local(result: &mut ActiveContext, context: &Map<String, Value>, override_protected: bool) -> Result<()> {
    for unsupported in ["@import", "@base"] {
        if context.contains_key(unsupported) {
            return Err(Error::new(format!("unsupported {unsupported}")));
        }
    }
    if let Some(version) = context.get("@version")
        && version.as_f64() != Some(1.1)
    {
        return Err(Error::new("invalid @version value"));
    }
    if let Some(vocab) = context.get("@vocab") {
        result.vocab = match vocab {
            Value::Null => None,
            Value::String(vocab) if is_absolute_iri(vocab) || vocab.starts_with("_:") => {
                expand_iri(result, Some(vocab), true)
            }
            _ => return Err(Error::new("invalid vocab mapping")),
        };
    }
    if let Some(language) = context.get("@language") {
        result.language = match language {
            Value::Null => None,
            Value::String(language) => Some(language.clone()),
            _ => return Err(Error::new("invalid default language")),
        };
    }
    if let Some(direction) = context.get("@direction") {
        result.direction = match direction {
            Value::Null => None,
            Value::String(direction) if direction == "ltr" || direction == "rtl" => Some(direction.clone()),
            _ => return Err(Error::new("invalid base direction")),
        };
    }
    let protected = match context.get("@protected") {
        None => false,
        Some(Value::Bool(protected)) => *protected,
        Some(_) => return Err(Error::new("invalid @protected value")),
    };

    let mut defined = Defined::new();
    for term in context.keys() {
        if [
            "@base",
            "@direction",
            "@import",
            "@language",
            "@propagate",
            "@protected",
            "@version",
            "@vocab",
        ]
        .contains(&term.as_str())
        {
            continue;
        }
        create_term_definition(result, context, term, &mut defined, protected, override_protected)?;
    }
    Ok(())
}

#[expect(clippy::too_many_lines, reason = "the spec's Create Term Definition, step for step")]
fn create_term_definition(
    active: &mut ActiveContext,
    local: &Map<String, Value>,
    term: &str,
    defined: &mut Defined,
    protected: bool,
    override_protected: bool,
) -> Result<()> {
    if let Some(done) = defined.get(term) {
        return if *done {
            Ok(())
        } else {
            Err(Error::new("cyclic IRI mapping"))
        };
    }
    if term.is_empty() {
        return Err(Error::new("invalid term definition"));
    }
    defined.insert(term.to_owned(), false);
    let value = local.get(term).cloned().unwrap_or(Value::Null);

    if term == "@type" {
        let valid = value.as_object().is_some_and(|map| {
            map.keys().all(|key| key == "@container" || key == "@protected")
                && map.get("@container").is_none_or(|container| container == "@set")
        });
        if !valid {
            return Err(Error::new("keyword redefinition"));
        }
    } else if is_keyword(term) {
        return Err(Error::new("keyword redefinition"));
    } else if looks_like_keyword(term) {
        return Err(Error::new("safe mode: reserved term"));
    }

    let previous = active.terms.remove(term);

    let mut simple = false;
    let value = match value {
        Value::Null => json!({ "@id": null }),
        Value::String(id) => {
            simple = true;
            json!({ "@id": id })
        }
        Value::Object(_) => value,
        _ => return Err(Error::new("invalid term definition")),
    };
    let value = value.as_object().expect("a term definition is a map");

    if !value.keys().all(|key| DEFINITION_KEYS.contains(&key.as_str())) {
        return Err(Error::new("invalid term definition"));
    }
    for unsupported in ["@reverse", "@nest", "@index"] {
        if value.contains_key(unsupported) {
            return Err(Error::new(format!("unsupported {unsupported}")));
        }
    }

    let mut definition = TermDefinition {
        iri: None,
        prefix: false,
        protected,
        kind: None,
        container: Vec::new(),
        context: None,
        language: None,
        direction: None,
    };
    if let Some(flag) = value.get("@protected") {
        definition.protected = flag.as_bool().ok_or_else(|| Error::new("invalid @protected value"))?;
    }

    if let Some(kind) = value.get("@type") {
        let kind = kind.as_str().ok_or_else(|| Error::new("invalid type mapping"))?;
        let kind = expand_iri_defining(active, kind, true, local, defined)?;
        let valid = kind
            .as_deref()
            .is_some_and(|kind| ["@id", "@json", "@none", "@vocab"].contains(&kind) || is_absolute_iri(kind));
        if !valid {
            return Err(Error::new("invalid type mapping"));
        }
        definition.kind = kind;
    }

    let colon = term.get(1..).and_then(|rest| rest.find(':')).map(|index| index + 1);
    match value.get("@id") {
        Some(id) if id.as_str() != Some(term) => match id {
            Value::Null => definition.iri = None,
            Value::String(id) => {
                if !is_keyword(id) && looks_like_keyword(id) {
                    return Err(Error::new("safe mode: reserved @id value"));
                }
                let iri = expand_iri_defining(active, id, true, local, defined)?
                    .filter(|iri| is_keyword(iri) || is_absolute_iri(iri) || iri.starts_with("_:"))
                    .ok_or_else(|| Error::new("invalid IRI mapping"))?;
                if iri == "@context" {
                    return Err(Error::new("invalid keyword alias"));
                }
                if colon.is_some_and(|colon| colon < term.len() - 1) || term.contains('/') {
                    defined.insert(term.to_owned(), true);
                    if expand_iri_defining(active, term, true, local, defined)?.as_deref() != Some(iri.as_str()) {
                        return Err(Error::new("invalid IRI mapping"));
                    }
                }
                if !term.contains(':')
                    && !term.contains('/')
                    && simple
                    && (iri.starts_with("_:") || iri.ends_with([':', '/', '?', '#', '[', ']', '@']))
                {
                    definition.prefix = true;
                }
                definition.iri = Some(iri);
            }
            _ => return Err(Error::new("invalid IRI mapping")),
        },
        _ => {
            if let Some(colon) = colon {
                let (prefix, suffix) = (&term[..colon], &term[colon + 1..]);
                if local.contains_key(prefix) {
                    create_term_definition(active, local, prefix, defined, false, false)?;
                }
                definition.iri = Some(match active.terms.get(prefix).and_then(|prefix| prefix.iri.as_ref()) {
                    Some(iri) => format!("{iri}{suffix}"),
                    None => term.to_owned(),
                });
            } else if term.contains('/') {
                definition.iri = expand_iri(active, Some(term), true);
                if !definition.iri.as_deref().is_some_and(is_absolute_iri) {
                    return Err(Error::new("invalid IRI mapping"));
                }
            } else if term == "@type" {
                definition.iri = Some("@type".to_owned());
            } else if let Some(vocab) = &active.vocab {
                definition.iri = Some(format!("{vocab}{term}"));
            } else {
                return Err(Error::new("invalid IRI mapping"));
            }
        }
    }

    if let Some(container) = value.get("@container") {
        let entries = match container {
            Value::Array(list) => list.clone(),
            other => vec![other.clone()],
        };
        let mut container = Vec::new();
        for entry in entries {
            match entry.as_str() {
                Some(entry @ ("@set" | "@list" | "@graph")) => container.push(entry.to_owned()),
                _ => return Err(Error::new("unsupported @container")),
            }
        }
        if container.iter().any(|entry| entry == "@list") && container.len() > 1 {
            return Err(Error::new("invalid container mapping"));
        }
        definition.container = container;
    }

    if let Some(context) = value.get("@context") {
        definition.context = Some(context.clone());
    }
    if !value.contains_key("@type") {
        if let Some(language) = value.get("@language") {
            definition.language = Some(match language {
                Value::Null => None,
                Value::String(language) => Some(language.clone()),
                _ => return Err(Error::new("invalid language mapping")),
            });
        }
        if let Some(direction) = value.get("@direction") {
            definition.direction = Some(match direction {
                Value::Null => None,
                Value::String(direction) if direction == "ltr" || direction == "rtl" => Some(direction.clone()),
                _ => return Err(Error::new("invalid base direction")),
            });
        }
    }
    if let Some(prefix) = value.get("@prefix") {
        match prefix {
            Value::Bool(prefix) if !term.contains(':') && !term.contains('/') => definition.prefix = *prefix,
            _ => return Err(Error::new("invalid term definition")),
        }
    }

    if !override_protected
        && let Some(previous) = previous
        && previous.protected
    {
        if !definition.same_as(&previous) {
            return Err(Error::new("protected term redefinition"));
        }
        definition = (*previous).clone();
    }

    active.terms.insert(term.to_owned(), Rc::new(definition));
    defined.insert(term.to_owned(), true);
    Ok(())
}

// ---- IRI Expansion ---------------------------------------------------------

/// IRI expansion while a local context is being processed: a term or prefix
/// it names that isn't defined yet is defined first.
fn expand_iri_defining(
    active: &mut ActiveContext,
    value: &str,
    vocab: bool,
    local: &Map<String, Value>,
    defined: &mut Defined,
) -> Result<Option<String>> {
    if is_keyword(value) {
        return Ok(Some(value.to_owned()));
    }
    if looks_like_keyword(value) {
        return Ok(None);
    }
    if local.contains_key(value) && defined.get(value) != Some(&true) {
        create_term_definition(active, local, value, defined, false, false)?;
    }
    if let Some(definition) = active.terms.get(value)
        && (definition.iri.as_deref().is_some_and(is_keyword) || vocab)
    {
        return Ok(definition.iri.clone());
    }
    if let Some(colon) = value.get(1..).and_then(|rest| rest.find(':')).map(|index| index + 1) {
        let (prefix, suffix) = (&value[..colon], &value[colon + 1..]);
        if prefix == "_" || suffix.starts_with("//") {
            return Ok(Some(value.to_owned()));
        }
        if local.contains_key(prefix) && defined.get(prefix) != Some(&true) {
            create_term_definition(active, local, prefix, defined, false, false)?;
        }
    }
    Ok(expand_iri(active, Some(value), vocab))
}

fn expand_iri(active: &ActiveContext, value: Option<&str>, vocab: bool) -> Option<String> {
    let value = value?;
    if is_keyword(value) {
        return Some(value.to_owned());
    }
    if looks_like_keyword(value) {
        return None;
    }
    if let Some(definition) = active.terms.get(value)
        && (definition.iri.as_deref().is_some_and(is_keyword) || vocab)
    {
        return definition.iri.clone();
    }

    if let Some(colon) = value.get(1..).and_then(|rest| rest.find(':')).map(|index| index + 1) {
        let (prefix, suffix) = (&value[..colon], &value[colon + 1..]);
        if prefix == "_" || suffix.starts_with("//") {
            return Some(value.to_owned());
        }
        if let Some(definition) = active.terms.get(prefix)
            && let Some(iri) = &definition.iri
            && definition.prefix
        {
            return Some(format!("{iri}{suffix}"));
        }
        if is_absolute_iri(value) {
            return Some(value.to_owned());
        }
    }
    if vocab && let Some(vocab) = &active.vocab {
        return Some(format!("{vocab}{value}"));
    }
    // Relative to the document: we never set a base, so it stays relative
    // and is left out of the RDF.
    Some(value.to_owned())
}

/// An `@id` or `@type` as safe mode allows it: an absolute IRI or a blank
/// node, never relative.
fn reference(iri: Option<String>, keyword: &str) -> Result<String> {
    iri.filter(|iri| is_absolute_iri(iri) || iri.starts_with("_:"))
        .ok_or_else(|| Error::new(format!("safe mode: relative {keyword} reference")))
}

// ---- Expansion -------------------------------------------------------------

fn as_list(value: Option<Value>) -> Vec<Value> {
    match value {
        Some(Value::Array(list)) => list,
        Some(other) => vec![other],
        None => vec![Value::Null],
    }
}

#[expect(clippy::too_many_lines, reason = "the spec's Expansion Algorithm, step for step")]
fn expand_element(
    active: &ActiveContext,
    active_property: Option<&str>,
    element: &Value,
    from_map: bool,
    depth: usize,
) -> Result<Option<Value>> {
    if depth > MAX_DEPTH {
        return Err(Error::new("document too deep"));
    }
    let definition = active_property.and_then(|property| active.terms.get(property)).cloned();
    let property_scoped = definition.as_ref().and_then(|definition| definition.context.clone());

    let element = match element {
        Value::Null => return Ok(None),
        Value::Array(items) => {
            let is_list = definition
                .as_ref()
                .is_some_and(|definition| definition.container.iter().any(|entry| entry == "@list"));
            let mut result = Vec::new();
            for item in items {
                let mut expanded = expand_element(active, active_property, item, from_map, depth + 1)?;
                if is_list && matches!(expanded, Some(Value::Array(_))) {
                    expanded = Some(json!({ "@list": expanded }));
                }
                match expanded {
                    Some(Value::Array(list)) => result.extend(list),
                    Some(other) => result.push(other),
                    None => {}
                }
            }
            return Ok(Some(Value::Array(result)));
        }
        Value::Object(map) => map,
        scalar => {
            let Some(active_property) = active_property.filter(|property| *property != "@graph") else {
                return Err(Error::new("safe mode: free-floating scalar"));
            };
            let scoped = match &property_scoped {
                Some(context) => process_context(active, context, &[], false, true)?,
                None => active.clone(),
            };
            return expand_value(&scoped, active_property, scalar).map(Some);
        }
    };

    let mut keys: Vec<&String> = element.keys().collect();
    let mut active = active.clone();
    if let Some(previous) = &active.previous
        && !from_map
    {
        let expanded_keys: Vec<Option<String>> = keys.iter().map(|key| expand_iri(&active, Some(key), true)).collect();
        let is_value = expanded_keys.iter().any(|key| key.as_deref() == Some("@value"));
        let only_id = keys.len() == 1 && expanded_keys[0].as_deref() == Some("@id");
        if !is_value && !only_id {
            active = (**previous).clone();
        }
    }
    if let Some(context) = &property_scoped {
        active = process_context(&active, context, &[], true, true)?;
    }
    if let Some(context) = element.get("@context") {
        active = process_context(&active, context, &[], false, true)?;
    }

    let type_scoped = active.clone();
    keys.sort();
    let mut input_type = None;
    for key in &keys {
        if expand_iri(&active, Some(key), true).as_deref() != Some("@type") {
            continue;
        }
        let types = match &element[key.as_str()] {
            Value::Array(list) => list.clone(),
            other => vec![other.clone()],
        };
        let mut strings: Vec<&str> = types.iter().filter_map(Value::as_str).collect();
        strings.sort_unstable();
        for term in strings {
            if let Some(definition) = type_scoped.terms.get(term)
                && let Some(context) = &definition.context
            {
                active = process_context(&active, context, &[], false, false)?;
            }
        }
        input_type = types
            .last()
            .and_then(Value::as_str)
            .and_then(|last| expand_iri(&active, Some(last), true));
    }

    let mut result = Map::new();
    let expanded_active_property = active_property.map(|property| expand_iri(&active, Some(property), true));
    for key in keys {
        if key == "@context" {
            continue;
        }
        let value = &element[key.as_str()];
        let expanded_property = expand_iri(&active, Some(key), true)
            .filter(|property| property.contains(':') || is_keyword(property))
            .ok_or_else(|| Error::new(format!("safe mode: invalid property {key}")))?;

        if is_keyword(&expanded_property) {
            if expanded_active_property.as_ref().and_then(Option::as_deref) == Some("@reverse") {
                return Err(Error::new("invalid reverse property map"));
            }
            if result.contains_key(&expanded_property) && expanded_property != "@type" {
                return Err(Error::new("colliding keywords"));
            }
            let at_top = active_property.is_none_or(|property| property == "@graph");
            let expanded_value = match expanded_property.as_str() {
                "@id" => match value {
                    Value::String(id) => Value::String(reference(expand_iri(&active, Some(id), false), "@id")?),
                    _ => return Err(Error::new("invalid @id value")),
                },
                "@type" => expand_types(&type_scoped, value, result.get("@type"))?,
                "@graph" => Value::Array(as_list(expand_element(
                    &active,
                    Some("@graph"),
                    value,
                    from_map,
                    depth + 1,
                )?)),
                "@value" => {
                    if input_type.as_deref() == Some("@json") {
                        return Err(Error::new("unsupported @json"));
                    }
                    match value {
                        Value::Array(_) | Value::Object(_) => return Err(Error::new("invalid value object value")),
                        Value::Null => return Err(Error::new("safe mode: null @value value")),
                        scalar => scalar.clone(),
                    }
                }
                "@language" => match value {
                    Value::String(language) if valid_language(language) => value.clone(),
                    _ => return Err(Error::new("safe mode: invalid @language value")),
                },
                "@direction" => return Err(Error::new("safe mode: rdfDirection not set")),
                "@list" if at_top => continue,
                "@list" => Value::Array(expand_list_items(
                    &active,
                    active_property.unwrap_or_default(),
                    value,
                    depth + 1,
                )?),
                "@set" => expand_element(&active, active_property, value, from_map, depth + 1)?.unwrap_or(Value::Null),
                other => return Err(Error::new(format!("unsupported {other}"))),
            };
            result.insert(expanded_property, expanded_value);
            continue;
        }

        let term_definition = active.terms.get(key.as_str()).cloned();
        let container = term_definition
            .as_ref()
            .map_or_else(Vec::new, |definition| definition.container.clone());
        if term_definition
            .as_ref()
            .is_some_and(|definition| definition.kind.as_deref() == Some("@json"))
        {
            return Err(Error::new("unsupported @json"));
        }
        let Some(mut expanded_value) = expand_element(&active, Some(key), value, false, depth + 1)? else {
            continue;
        };
        if container.iter().any(|entry| entry == "@list")
            && !expanded_value.as_object().is_some_and(|map| map.contains_key("@list"))
        {
            expanded_value = json!({ "@list": as_list(Some(expanded_value)) });
        }
        if container.iter().any(|entry| entry == "@graph") {
            expanded_value = Value::Array(
                as_list(Some(expanded_value))
                    .into_iter()
                    .map(|item| json!({ "@graph": as_list(Some(item)) }))
                    .collect(),
            );
        }
        let entry = result
            .entry(expanded_property)
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(values) = entry {
            values.extend(as_list(Some(expanded_value)));
        }
    }

    if result.contains_key("@value") {
        let allowed = ["@direction", "@index", "@language", "@type", "@value"];
        if !result.keys().all(|key| allowed.contains(&key.as_str())) {
            return Err(Error::new("invalid value object"));
        }
        if result.contains_key("@type") && (result.contains_key("@language") || result.contains_key("@direction")) {
            return Err(Error::new("invalid value object"));
        }
        if result.contains_key("@language") && !result["@value"].is_string() {
            return Err(Error::new("invalid language-tagged value"));
        }
        if let Some(kind) = result.get("@type")
            && !kind.as_str().is_some_and(is_absolute_iri)
        {
            return Err(Error::new("invalid typed value"));
        }
    } else if let Some(kind) = result.get("@type") {
        if !kind.is_array() {
            let kind = kind.clone();
            result.insert("@type".to_owned(), Value::Array(vec![kind]));
        }
    } else if result.contains_key("@set") || result.contains_key("@list") {
        if result.len() > 1 {
            return Err(Error::new("invalid set or list object"));
        }
        if let Some(set) = result.remove("@set") {
            return Ok(Some(set).filter(|set| !set.is_null()));
        }
    }

    if result.len() == 1 && result.contains_key("@language") {
        return Err(Error::new("safe mode: object with only @language"));
    }
    if active_property.is_none_or(|property| property == "@graph")
        && (result.is_empty()
            || result.contains_key("@value")
            || result.contains_key("@list")
            || (result.len() == 1 && result.contains_key("@id")))
    {
        return Err(Error::new("safe mode: dropped top-level object"));
    }

    Ok(Some(Value::Object(result)))
}

fn valid_language(language: &str) -> bool {
    let mut parts = language.split('-');
    let first = parts.next().unwrap_or_default();
    (1..=8).contains(&first.len())
        && first.bytes().all(|byte| byte.is_ascii_alphabetic())
        && parts.all(|part| (1..=8).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_alphanumeric()))
}

/// A `@list`'s items: an array among them is a list of its own, as the
/// reference implementation reads it.
fn expand_list_items(active: &ActiveContext, active_property: &str, value: &Value, depth: usize) -> Result<Vec<Value>> {
    if depth > MAX_DEPTH {
        return Err(Error::new("document too deep"));
    }
    let items = match value {
        Value::Array(list) => list.iter().collect::<Vec<_>>(),
        other => vec![other],
    };
    let mut result = Vec::new();
    for item in items {
        if item.is_array() {
            result.push(json!({ "@list": expand_list_items(active, active_property, item, depth + 1)? }));
            continue;
        }
        match expand_element(active, Some(active_property), item, false, depth + 1)? {
            Some(Value::Array(list)) => result.extend(list),
            Some(other) => result.push(other),
            None => {}
        }
    }
    Ok(result)
}

fn expand_types(type_scoped: &ActiveContext, value: &Value, existing: Option<&Value>) -> Result<Value> {
    let expand = |kind: &str| reference(expand_iri(type_scoped, Some(kind), true), "@type");
    let expanded = match value {
        Value::String(kind) => Value::String(expand(kind)?),
        Value::Array(kinds) if kinds.iter().all(Value::is_string) => Value::Array(
            kinds
                .iter()
                .filter_map(Value::as_str)
                .map(|kind| expand(kind).map(Value::String))
                .collect::<Result<_>>()?,
        ),
        _ => return Err(Error::new("invalid type value")),
    };
    Ok(match existing {
        None => expanded,
        Some(existing) => {
            let mut all = as_list(Some(existing.clone()));
            all.extend(as_list(Some(expanded)));
            Value::Array(all)
        }
    })
}

fn expand_value(active: &ActiveContext, active_property: &str, value: &Value) -> Result<Value> {
    let definition = active.terms.get(active_property);
    let kind = definition.and_then(|definition| definition.kind.as_deref());
    if let Value::String(id) = value {
        match kind {
            Some("@id") => return Ok(json!({ "@id": reference(expand_iri(active, Some(id), false), "@id")? })),
            Some("@vocab") => return Ok(json!({ "@id": reference(expand_iri(active, Some(id), true), "@id")? })),
            _ => {}
        }
    }

    let mut result = Map::from_iter([("@value".to_owned(), value.clone())]);
    if let Some(kind) = kind.filter(|kind| !["@id", "@vocab", "@none"].contains(kind)) {
        result.insert("@type".to_owned(), Value::String(kind.to_owned()));
    } else if value.is_string() {
        let language = match definition.and_then(|definition| definition.language.clone()) {
            Some(language) => language,
            None => active.language.clone(),
        };
        let direction = match definition.and_then(|definition| definition.direction.clone()) {
            Some(direction) => direction,
            None => active.direction.clone(),
        };
        if let Some(language) = language {
            result.insert("@language".to_owned(), Value::String(language));
        }
        if direction.is_some() {
            return Err(Error::new("safe mode: rdfDirection not set"));
        }
    }
    Ok(Value::Object(result))
}

// ---- Node Map Generation ---------------------------------------------------

/// Graph name, then subject, then the node's members.
type NodeMap = BTreeMap<String, BTreeMap<String, Map<String, Value>>>;

#[derive(Default)]
struct NodeMapGenerator {
    blank_nodes: HashMap<String, String>,
    counter: usize,
}

impl NodeMapGenerator {
    fn generate(
        &mut self,
        element: &Value,
        node_map: &mut NodeMap,
        graph: &str,
        subject: Option<&str>,
        property: Option<&str>,
    ) {
        if let Value::Array(items) = element {
            for item in items {
                self.generate(item, node_map, graph, subject, property);
            }
            return;
        }
        let empty = Map::new();
        let element = element.as_object().unwrap_or(&empty);

        if element.contains_key("@value") {
            Self::add_value(
                node_map,
                graph,
                subject,
                property,
                Value::Object(element.clone()),
                false,
            );
            return;
        }
        if let Some(list) = element.get("@list") {
            let items = self.list_items(list, node_map, graph);
            Self::add_value(node_map, graph, subject, property, json!({ "@list": items }), true);
            return;
        }

        let id = self.node(element, node_map, graph);
        if property.is_some() {
            Self::add_value(node_map, graph, subject, property, json!({ "@id": id }), false);
        }
    }

    /// Adds a node object to the map, and returns its id.
    fn node(&mut self, element: &Map<String, Value>, node_map: &mut NodeMap, graph: &str) -> String {
        let id = match element.get("@id").and_then(Value::as_str) {
            None => self.blank_node(None),
            Some(id) if id.starts_with("_:") => self.blank_node(Some(id)),
            Some(id) => id.to_owned(),
        };
        node_map
            .entry(graph.to_owned())
            .or_default()
            .entry(id.clone())
            .or_insert_with(|| Map::from_iter([("@id".to_owned(), Value::String(id.clone()))]));

        if let Some(Value::Array(kinds)) = element.get("@type") {
            for kind in kinds.iter().filter_map(Value::as_str) {
                let kind = if kind.starts_with("_:") {
                    self.blank_node(Some(kind))
                } else {
                    kind.to_owned()
                };
                let node = node_map
                    .get_mut(graph)
                    .and_then(|nodes| nodes.get_mut(&id))
                    .expect("just made");
                let types = node.entry("@type").or_insert_with(|| Value::Array(Vec::new()));
                if let Value::Array(types) = types
                    && !types.iter().any(|existing| existing.as_str() == Some(kind.as_str()))
                {
                    types.push(Value::String(kind));
                }
            }
        }
        if let Some(graph_items) = element.get("@graph") {
            node_map.entry(id.clone()).or_default();
            for item in graph_items.as_array().into_iter().flatten() {
                self.generate(item, node_map, &id, None, None);
            }
        }

        let mut properties: Vec<&String> = element.keys().collect();
        properties.sort();
        for property in properties {
            if ["@id", "@type", "@graph", "@index", "@reverse", "@included"].contains(&property.as_str()) {
                continue;
            }
            let key = if property.starts_with("_:") {
                self.blank_node(Some(property))
            } else {
                property.clone()
            };
            node_map
                .get_mut(graph)
                .and_then(|nodes| nodes.get_mut(&id))
                .expect("just made")
                .entry(key.clone())
                .or_insert_with(|| Value::Array(Vec::new()));
            self.generate(&element[property.as_str()], node_map, graph, Some(&id), Some(&key));
        }
        id
    }

    /// A list's items as the node map holds them: values as they are, nodes
    /// by reference.
    fn list_items(&mut self, items: &Value, node_map: &mut NodeMap, graph: &str) -> Vec<Value> {
        let mut flattened = Vec::new();
        let empty = Map::new();
        for item in items.as_array().into_iter().flatten() {
            let item = item.as_object().unwrap_or(&empty);
            if item.contains_key("@value") {
                flattened.push(Value::Object(item.clone()));
            } else if let Some(list) = item.get("@list") {
                flattened.push(json!({ "@list": self.list_items(list, node_map, graph) }));
            } else {
                flattened.push(json!({ "@id": self.node(item, node_map, graph) }));
            }
        }
        flattened
    }

    fn add_value(
        node_map: &mut NodeMap,
        graph: &str,
        subject: Option<&str>,
        property: Option<&str>,
        value: Value,
        allow_duplicate: bool,
    ) {
        let (Some(subject), Some(property)) = (subject, property) else {
            return;
        };
        let values = node_map
            .entry(graph.to_owned())
            .or_default()
            .entry(subject.to_owned())
            .or_default()
            .entry(property)
            .or_insert_with(|| Value::Array(Vec::new()));
        let Value::Array(values) = values else {
            return;
        };
        if !allow_duplicate && values.iter().any(|existing| same_value(existing, &value)) {
            return;
        }
        values.push(value);
    }

    fn blank_node(&mut self, old: Option<&str>) -> String {
        if let Some(old) = old
            && let Some(new) = self.blank_nodes.get(old)
        {
            return new.clone();
        }
        let new = format!("_:b{}", self.counter);
        self.counter += 1;
        if let Some(old) = old {
            self.blank_nodes.insert(old.to_owned(), new.clone());
        }
        new
    }

    // ---- Deserialize JSON-LD to RDF ----------------------------------------

    fn quads(&mut self, node_map: &NodeMap) -> Result<Vec<Quad>> {
        let mut quads = Vec::new();
        for (graph_name, nodes) in node_map {
            if graph_name != "@default" && !is_absolute_iri(graph_name) && !graph_name.starts_with("_:") {
                continue;
            }
            let graph = (graph_name != "@default").then(|| Term::of(graph_name));
            for (subject, node) in nodes {
                if !is_absolute_iri(subject) && !subject.starts_with("_:") {
                    continue;
                }
                let mut properties: Vec<&String> = node.keys().collect();
                properties.sort();
                for property in properties {
                    if property == "@type" {
                        for kind in node["@type"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                            if is_absolute_iri(kind) || kind.starts_with("_:") {
                                quads.push(Quad {
                                    subject: Term::of(subject),
                                    predicate: Term::Iri(RDF_TYPE.to_owned()),
                                    object: Term::of(kind),
                                    graph: graph.clone(),
                                });
                            }
                        }
                        continue;
                    }
                    if is_keyword(property) || property.starts_with("_:") || !is_absolute_iri(property) {
                        continue;
                    }
                    for item in node[property.as_str()].as_array().into_iter().flatten() {
                        let object = match item.get("@list") {
                            Some(list) => Some(self.list(list, graph.as_ref(), &mut quads)?),
                            None => object_term(item)?,
                        };
                        if let Some(object) = object {
                            quads.push(Quad {
                                subject: Term::of(subject),
                                predicate: Term::Iri(property.clone()),
                                object,
                                graph: graph.clone(),
                            });
                        }
                    }
                }
            }
        }
        Ok(quads)
    }

    fn list(&mut self, items: &Value, graph: Option<&Term>, quads: &mut Vec<Quad>) -> Result<Term> {
        let items = items.as_array().map_or(&[][..], Vec::as_slice);
        if items.is_empty() {
            return Ok(Term::Iri(RDF_NIL.to_owned()));
        }
        let nodes: Vec<Term> = items.iter().map(|_| Term::Blank(self.blank_node(None))).collect();
        for (index, item) in items.iter().enumerate() {
            let object = match item.get("@list") {
                Some(list) => Some(self.list(list, graph, quads)?),
                None => object_term(item)?,
            };
            if let Some(object) = object {
                quads.push(Quad {
                    subject: nodes[index].clone(),
                    predicate: Term::Iri(RDF_FIRST.to_owned()),
                    object,
                    graph: graph.cloned(),
                });
            }
            quads.push(Quad {
                subject: nodes[index].clone(),
                predicate: Term::Iri(RDF_REST.to_owned()),
                object: nodes
                    .get(index + 1)
                    .cloned()
                    .unwrap_or_else(|| Term::Iri(RDF_NIL.to_owned())),
                graph: graph.cloned(),
            });
        }
        Ok(nodes[0].clone())
    }
}

fn same_value(a: &Value, b: &Value) -> bool {
    let (a_id, b_id) = (a.get("@id"), b.get("@id"));
    if a_id.is_some() || b_id.is_some() {
        return a_id.is_some() && a_id == b_id;
    }
    if a.get("@value").is_some() && b.get("@value").is_some() {
        return ["@value", "@type", "@language", "@direction", "@index"]
            .iter()
            .all(|key| a.get(key) == b.get(key));
    }
    false
}

/// Past 2^53 a JavaScript verifier reads another number than we wrote.
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

fn object_term(item: &Value) -> Result<Option<Term>> {
    if let Some(id) = item.get("@id") {
        let id = id.as_str().unwrap_or_default();
        return Ok((is_absolute_iri(id) || id.starts_with("_:")).then(|| Term::of(id)));
    }

    let value = &item["@value"];
    let datatype = item.get("@type").and_then(Value::as_str);
    if datatype.is_some_and(|datatype| !is_absolute_iri(datatype)) {
        return Ok(None);
    }
    let literal = |value: String, default: &str| Term::Literal {
        value,
        datatype: datatype.unwrap_or(default).to_owned(),
        language: None,
    };
    Ok(Some(match value {
        Value::Bool(flag) => literal(flag.to_string(), XSD_BOOLEAN),
        Value::Number(number) => {
            let is_integer = number.is_i64() || number.is_u64();
            let float = number.as_f64().unwrap_or_default();
            if float.abs() > MAX_SAFE_INTEGER && (is_integer || float.fract() == 0.0) && float.abs() < 1e21 {
                return Err(Error::new("integer too large to canonicalize the same everywhere"));
            }
            let is_double =
                (!is_integer && (float.fract() != 0.0 || float.abs() >= 1e21)) || datatype == Some(XSD_DOUBLE);
            if is_double {
                literal(canonical_double(float), XSD_DOUBLE)
            } else if is_integer {
                literal(number.to_string(), XSD_INTEGER)
            } else {
                // Adding zero writes -0 as 0, as JavaScript does.
                literal(format!("{:.0}", float + 0.0), XSD_INTEGER)
            }
        }
        Value::String(text) => match item.get("@language").and_then(Value::as_str) {
            Some(language) => Term::Literal {
                value: text.clone(),
                datatype: RDF_LANG_STRING.to_owned(),
                language: Some(language.to_owned()),
            },
            None => literal(text.clone(), XSD_STRING),
        },
        _ => literal(String::new(), XSD_STRING),
    }))
}

/// XSD's canonical double, as JavaScript's `toExponential(15)` with its
/// zeros trimmed: `1.5E0`, `1.0E21`.
fn canonical_double(value: f64) -> String {
    let formatted = format!("{value:.15e}");
    let (mantissa, exponent) = formatted.split_once('e').unwrap_or((&formatted, "0"));
    let mut mantissa = mantissa.trim_end_matches('0').trim_end_matches('.').to_owned();
    if !mantissa.contains('.') {
        mantissa.push_str(".0");
    }
    format!("{mantissa}E{}", exponent.parse::<i32>().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    #[test]
    fn doubles_are_written_as_xsd_writes_them() {
        assert_eq!(super::canonical_double(1.5), "1.5E0");
        assert_eq!(super::canonical_double(1e21), "1.0E21");
        assert_eq!(super::canonical_double(-0.000_25), "-2.5E-4");
    }
}
