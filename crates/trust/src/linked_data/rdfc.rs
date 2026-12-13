//! RDF Dataset Canonicalization (W3C RDFC-1.0, SHA-256): one N-Quads
//! serialization of a dataset however its blank nodes were labelled. The
//! spec's algorithm, step for step: first-degree hashes, then Hash N-Degree
//! Quads for blank nodes those leave tied.
//!
//! A dataset built to make that search explode is refused, the way the
//! reference implementation refuses it by default: at most one deep hash
//! per tied blank node.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use sha2::{Digest, Sha256};

use super::{Error, Quad, RDF_LANG_STRING, Result, Term, XSD_STRING};

/// RDFC-1.0's identifier issuer: a prefix and a counter, remembering what it
/// issued and in what order.
#[derive(Debug, Clone)]
struct IdentifierIssuer {
    prefix: &'static str,
    issued: HashMap<String, String>,
    order: Vec<String>,
}

impl IdentifierIssuer {
    fn new(prefix: &'static str) -> Self {
        Self {
            prefix,
            issued: HashMap::new(),
            order: Vec::new(),
        }
    }

    fn issue(&mut self, existing: &str) -> String {
        if let Some(issued) = self.issued.get(existing) {
            return issued.clone();
        }
        let issued = format!("{}{}", self.prefix, self.order.len());
        self.issued.insert(existing.to_owned(), issued.clone());
        self.order.push(existing.to_owned());
        issued
    }

    fn get(&self, existing: &str) -> Option<&String> {
        self.issued.get(existing)
    }
}

struct Canonicalizer<'a> {
    quads_of: HashMap<&'a str, Vec<&'a Quad>>,
    canonical: IdentifierIssuer,
    remaining_deep_iterations: usize,
}

/// The canonical N-Quads of `quads`, one line each, sorted, every line
/// ending in a newline.
pub fn canonicalize(quads: &[Quad]) -> Result<String> {
    let mut canonicalizer = Canonicalizer {
        quads_of: HashMap::new(),
        canonical: IdentifierIssuer::new("c14n"),
        remaining_deep_iterations: 0,
    };
    let mut blank_nodes: Vec<&str> = Vec::new();
    for quad in quads {
        // A quad counts once for a blank node, even one it names twice.
        let mut named: Vec<&str> = Vec::new();
        for term in [Some(&quad.subject), Some(&quad.object), quad.graph.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Term::Blank(id) = term
                && !named.contains(&id.as_str())
            {
                named.push(id);
                let entry = canonicalizer.quads_of.entry(id).or_default();
                if entry.is_empty() {
                    blank_nodes.push(id);
                }
                entry.push(quad);
            }
        }
    }

    let mut by_hash: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for id in &blank_nodes {
        by_hash.entry(canonicalizer.hash_first_degree(id)).or_default().push(id);
    }

    let mut tied = Vec::new();
    for ids in by_hash.into_values() {
        if ids.len() > 1 {
            tied.push(ids);
        } else {
            canonicalizer.canonical.issue(ids[0]);
        }
    }

    canonicalizer.remaining_deep_iterations = tied.iter().map(Vec::len).sum();
    for ids in tied {
        let mut paths = Vec::new();
        for id in ids {
            if canonicalizer.canonical.get(id).is_some() {
                continue;
            }
            let mut issuer = IdentifierIssuer::new("b");
            issuer.issue(id);
            paths.push(canonicalizer.hash_n_degree(id, issuer)?);
        }
        paths.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, issuer) in paths {
            for existing in &issuer.order {
                canonicalizer.canonical.issue(existing);
            }
        }
    }

    let mut lines: Vec<String> = quads
        .iter()
        .map(|quad| {
            serialize(quad, &|id| {
                format!("_:{}", canonicalizer.canonical.get(id).map_or("", String::as_str))
            })
        })
        .collect();
    lines.sort();
    Ok(lines.concat())
}

impl<'a> Canonicalizer<'a> {
    fn hash_first_degree(&self, id: &str) -> String {
        let mut lines: Vec<String> = self.quads_of[id]
            .iter()
            .map(|quad| {
                serialize(quad, &|other| {
                    if other == id {
                        "_:a".to_owned()
                    } else {
                        "_:z".to_owned()
                    }
                })
            })
            .collect();
        lines.sort();
        sha256_hex(lines.concat().as_bytes())
    }

    fn hash_related(&self, related: &str, quad: &Quad, issuer: &IdentifierIssuer, position: &str) -> String {
        let identifier = match (self.canonical.get(related), issuer.get(related)) {
            (Some(label), _) | (None, Some(label)) => format!("_:{label}"),
            (None, None) => self.hash_first_degree(related),
        };
        let mut input = position.to_owned();
        if position != "g"
            && let Term::Iri(predicate) = &quad.predicate
        {
            let _ = write!(input, "<{predicate}>");
        }
        input.push_str(&identifier);
        sha256_hex(input.as_bytes())
    }

    fn hash_n_degree(&mut self, id: &'a str, mut issuer: IdentifierIssuer) -> Result<(String, IdentifierIssuer)> {
        if self.remaining_deep_iterations == 0 {
            return Err(Error::new("too many blank nodes to canonicalize"));
        }
        self.remaining_deep_iterations -= 1;

        let mut related: BTreeMap<String, Vec<&'a str>> = BTreeMap::new();
        for quad in self.quads_of[id].clone() {
            for (term, position) in [
                (Some(&quad.subject), "s"),
                (Some(&quad.object), "o"),
                (quad.graph.as_ref(), "g"),
            ] {
                if let Some(Term::Blank(other)) = term
                    && other != id
                {
                    related
                        .entry(self.hash_related(other, quad, &issuer, position))
                        .or_default()
                        .push(other);
                }
            }
        }

        let mut data = String::new();
        for (hash, nodes) in related {
            data.push_str(&hash);
            let mut chosen_path = String::new();
            let mut chosen_issuer: Option<IdentifierIssuer> = None;
            for permutation in permutations(&nodes) {
                let mut issuer_copy = issuer.clone();
                let mut path = String::new();
                let mut recursion = Vec::new();
                let mut skip = false;
                for node in permutation.iter().copied() {
                    if let Some(canonical) = self.canonical.get(node) {
                        let _ = write!(path, "_:{canonical}");
                    } else {
                        if issuer_copy.get(node).is_none() {
                            recursion.push(node);
                        }
                        let _ = write!(path, "_:{}", issuer_copy.issue(node));
                    }
                    if worse(&path, &chosen_path) {
                        skip = true;
                        break;
                    }
                }
                if skip {
                    continue;
                }
                for node in recursion {
                    let (result_hash, result_issuer) = self.hash_n_degree(node, issuer_copy.clone())?;
                    let _ = write!(path, "_:{}<{result_hash}>", issuer_copy.issue(node));
                    issuer_copy = result_issuer;
                    if worse(&path, &chosen_path) {
                        skip = true;
                        break;
                    }
                }
                if skip {
                    continue;
                }
                if chosen_path.is_empty() || path < chosen_path {
                    chosen_path = path;
                    chosen_issuer = Some(issuer_copy);
                }
            }
            data.push_str(&chosen_path);
            if let Some(chosen) = chosen_issuer {
                issuer = chosen;
            }
        }

        Ok((sha256_hex(data.as_bytes()), issuer))
    }
}

/// Whether a path being built can no longer beat the chosen one.
fn worse(path: &str, chosen: &str) -> bool {
    !chosen.is_empty() && path.len() >= chosen.len() && path > chosen
}

/// Every order of `items`, each item first in turn, as the spec walks them.
fn permutations<'a>(items: &[&'a str]) -> Vec<Vec<&'a str>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut all = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let mut rest = items.to_vec();
        rest.remove(index);
        for mut permutation in permutations(&rest) {
            permutation.insert(0, item);
            all.push(permutation);
        }
    }
    all
}

/// One quad as an N-Quads line, a blank node labelled by `label`.
fn serialize(quad: &Quad, label: &dyn Fn(&str) -> String) -> String {
    let mut line = format!(
        "{} {} {}",
        term_string(&quad.subject, label),
        term_string(&quad.predicate, label),
        term_string(&quad.object, label)
    );
    if let Some(graph) = &quad.graph {
        line.push(' ');
        line.push_str(&term_string(graph, label));
    }
    line.push_str(" .\n");
    line
}

fn term_string(term: &Term, label: &dyn Fn(&str) -> String) -> String {
    match term {
        Term::Iri(iri) => format!("<{}>", escape_iri(iri)),
        Term::Blank(id) => label(id),
        Term::Literal {
            value,
            datatype,
            language,
        } => {
            let suffix = match language {
                Some(language) if datatype == RDF_LANG_STRING => format!("@{language}"),
                _ if datatype == XSD_STRING => String::new(),
                _ => format!("^^<{}>", escape_iri(datatype)),
            };
            format!("\"{}\"{suffix}", escape_literal(value))
        }
    }
}

fn escape_literal(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\u{8}' => escaped.push_str("\\b"),
            '\t' => escaped.push_str("\\t"),
            '\n' => escaped.push_str("\\n"),
            '\u{c}' => escaped.push_str("\\f"),
            '\r' => escaped.push_str("\\r"),
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\0'..='\u{1f}' | '\u{7f}' => {
                let _ = write!(escaped, "\\u{:04X}", u32::from(character));
            }
            other => escaped.push(other),
        }
    }
    escaped
}

fn escape_iri(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        if matches!(
            character,
            '\0'..=' ' | '<' | '>' | '"' | '{' | '}' | '|' | '^' | '`' | '\\'
        ) {
            let _ = write!(escaped, "\\u{:04X}", u32::from(character));
        } else {
            escaped.push(character);
        }
    }
    escaped
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
