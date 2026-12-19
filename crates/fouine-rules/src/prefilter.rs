#![forbid(unsafe_code)]

use aho_corasick::AhoCorasick;
use serde::{Deserialize, Serialize};

use fouine_core::{DetMap, DetSet, RuleId};

/// Declarative boolean AST/text pattern expression (`ADR-007 §2.1`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatternExpr {
    Literal(String),
    And(Vec<PatternExpr>),
    Or(Vec<PatternExpr>),
    Not(Box<PatternExpr>),
    Any,
}

fn try_parse_qualified_type_metavar(rest: &str) -> Option<(&str, usize)> {
    let bytes = rest.as_bytes();
    let mut pos = 0usize;
    let mut dots = 0usize;
    let mut last_seg;
    loop {
        let start = pos;
        if pos >= bytes.len() || !(bytes[pos].is_ascii_alphabetic() || bytes[pos] == b'_') {
            return None;
        }
        while pos < bytes.len() && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
            pos += 1;
        }
        last_seg = &rest[start..pos];
        if pos < bytes.len() && bytes[pos] == b'.' {
            dots += 1;
            pos += 1;
        } else {
            break;
        }
    }
    if dots == 0
        || !last_seg
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_uppercase())
    {
        return None;
    }
    let after_ty = pos;
    while pos < bytes.len() {
        if bytes[pos] == b'<' {
            let close_rel = rest[pos..].find('>')?;
            pos += close_rel + 1;
        } else if bytes[pos..].starts_with(b"[]") {
            pos += 2;
        } else {
            break;
        }
    }
    let ws_start = pos;
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos == ws_start || pos + 1 >= bytes.len() || bytes[pos] != b'$' {
        return None;
    }
    let after_dollar = bytes[pos + 1];
    if after_dollar.is_ascii_alphanumeric() || after_dollar == b'_' {
        Some((last_seg, after_ty.max(pos)))
    } else {
        None
    }
}

impl PatternExpr {
    /// Extracts fixed identifier/keyword tokens from an OpenGrep snippet by stripping
    /// metavariables (`$VAR`, `$_`, `$...ARGS`), typed metavariables (`(Type $VAR)`), and ellipses (`...`).
    pub fn from_code_snippet(snippet: &str) -> Self {
        let mut literals = Vec::new();
        let mut cur = String::new();
        let bytes = snippet.as_bytes();
        let mut i = 0;

        while i < bytes.len() {
            let Some(ch) = snippet[i..].chars().next() else {
                break;
            };
            // Typed metavariable `(TypeName $VAR)`:
            // - When inside a call argument (`renderRaw((HttpServletRequest $REQ))`), skip `TypeName`
            //   so cross-file return-value calls without local type imports still pass prefiltering (`Gate 7`).
            // - When leading at index 0 (`(HttpServletRequest $REQ)`, `(java.io.File $F) = ...`,
            //   `(PrintWriter $W).$M(...)`), the short base type (`HttpServletRequest`, `File`, `PrintWriter`)
            //   is required in the file (`ADR-007 §2.1`).
            if ch == '('
                && let Some(close_rel) = snippet[i + 1..].find(')')
            {
                let inner = snippet[i + 1..i + 1 + close_rel].trim();
                let parts: Vec<&str> = inner.split_whitespace().collect();
                if parts.len() == 2
                    && parts[1].starts_with('$')
                    && parts[0]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic())
                    && !parts[0].ends_with(',')
                    && parts[0].chars().all(|c| {
                        c.is_ascii_alphanumeric()
                            || matches!(
                                c,
                                '_' | '.' | ':' | '[' | ']' | '<' | '>' | '$' | ',' | '*'
                            )
                    })
                {
                    if !cur.is_empty() {
                        literals.push(std::mem::take(&mut cur));
                    }
                    if snippet[..i].trim().is_empty() {
                        let base_ty = parts[0]
                            .split('<')
                            .next()
                            .unwrap_or(parts[0])
                            .trim_matches(|c: char| matches!(c, '[' | ']' | '*' | '&' | '?'))
                            .rsplit(['.', ':'])
                            .next()
                            .unwrap_or("");
                        if base_ty.len() >= 2 {
                            literals.push(base_ty.to_string());
                        }
                    }
                    i += close_rel + 2;
                    continue;
                }
            }
            // Skip quoted OpenGrep string-regex literals `"=~/.../[flags]"` completely so regex
            // alternations like `"=~/(sh|bash|zsh)/"` never become required `AND` literals!
            if (bytes[i..].starts_with(b"\"=~/") || bytes[i..].starts_with(b"'=~/"))
                && let Some(quote) = snippet[i..].chars().next()
            {
                if !cur.is_empty() {
                    literals.push(std::mem::take(&mut cur));
                }
                i += quote.len_utf8();
                let mut escaped = false;
                for qch in snippet[i..].chars() {
                    i += qch.len_utf8();
                    if escaped {
                        escaped = false;
                        continue;
                    }
                    if qch == '\\' {
                        escaped = true;
                        continue;
                    }
                    if qch == quote {
                        break;
                    }
                }
                continue;
            }
            if ch == '$' {
                if !cur.is_empty() {
                    literals.push(std::mem::take(&mut cur));
                }
                i += 1;
                while let Some(next_ch) = snippet[i..].chars().next() {
                    if next_ch.is_ascii_alphanumeric() || next_ch == '_' || next_ch == '.' {
                        i += next_ch.len_utf8();
                    } else {
                        break;
                    }
                }
                continue;
            }
            // Qualified type declaration (`java.sql.Statement $S`, `groovy.lang.GroovyShell $SHELL`):
            // omit lowercase package prefixes (`java`, `sql`, `groovy`, `lang`) and require only
            // the short `UpperType` so files using `import java.sql.*;` or same-package types pass.
            if cur.is_empty()
                && ch.is_ascii_lowercase()
                && let Some((short_ty, consumed)) = try_parse_qualified_type_metavar(&snippet[i..])
            {
                if short_ty.len() >= 2 {
                    literals.push(short_ty.to_string());
                }
                i += consumed;
                continue;
            }
            if ch.is_alphanumeric() || ch == '_' {
                cur.push(ch);
            } else if !cur.is_empty() {
                literals.push(std::mem::take(&mut cur));
            }
            i += ch.len_utf8();
        }
        if !cur.is_empty() {
            literals.push(cur);
        }

        let unique: DetSet<String> = literals.into_iter().filter(|s| s.len() >= 2).collect();
        if unique.is_empty() {
            Self::Any
        } else if unique.len() == 1 {
            Self::Literal(unique.into_iter().next().unwrap())
        } else {
            Self::And(unique.into_iter().map(Self::Literal).collect())
        }
    }

    /// Reference brute-force evaluator over raw text (the Gate 4 oracle).
    pub fn matches_text(&self, text: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Literal(lit) => text.contains(lit.as_str()),
            Self::And(children) => children.iter().all(|c| c.matches_text(text)),
            Self::Or(children) => children.iter().any(|c| c.matches_text(text)),
            Self::Not(inner) => !inner.matches_text(text),
        }
    }

    /// Sound monotonic Required-Literal Formula `L(P)` (`ADR-007 §2.1`):
    /// - `L(Literal(s)) = Atom(s)`
    /// - `L(And(xs)) = And(L(x)...)`
    /// - `L(Or(xs)) = Or(L(x)...)`
    /// - `L(Not(_)) = True`  (negations NEVER contribute required literals!)
    /// - `L(Any) = True`
    ///
    /// Soundness theorem: for ALL texts `t` and ALL `P`, `P.matches_text(t) ==> L(P).eval(atoms(t))`.
    pub fn required_literals(&self) -> LiteralFormula {
        match self {
            Self::Any | Self::Not(_) => LiteralFormula::True,
            Self::Literal(s) if s.is_empty() => LiteralFormula::True,
            Self::Literal(s) => LiteralFormula::Atom(s.clone()),
            Self::And(children) => {
                let mut reduced = Vec::new();
                for c in children {
                    match c.required_literals() {
                        LiteralFormula::True => {}
                        LiteralFormula::False => return LiteralFormula::False,
                        other => reduced.push(other),
                    }
                }
                match reduced.len() {
                    0 => LiteralFormula::True,
                    1 => reduced.into_iter().next().unwrap(),
                    _ => LiteralFormula::And(reduced),
                }
            }
            Self::Or(children) => {
                if children.is_empty() {
                    return LiteralFormula::False;
                }
                let mut reduced = Vec::new();
                for c in children {
                    match c.required_literals() {
                        LiteralFormula::True => return LiteralFormula::True,
                        LiteralFormula::False => {}
                        other => reduced.push(other),
                    }
                }
                match reduced.len() {
                    0 => LiteralFormula::False,
                    1 => reduced.into_iter().next().unwrap(),
                    _ => LiteralFormula::Or(reduced),
                }
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum LiteralFormula {
    True,
    False,
    Atom(String),
    And(Vec<LiteralFormula>),
    Or(Vec<LiteralFormula>),
}

impl LiteralFormula {
    fn collect_atoms(&self, out: &mut DetSet<String>) {
        match self {
            Self::True | Self::False => {}
            Self::Atom(s) => {
                out.insert(s.clone());
            }
            Self::And(cs) | Self::Or(cs) => {
                for c in cs {
                    c.collect_atoms(out);
                }
            }
        }
    }

    fn compile_ids(&self, atom_ids: &DetMap<String, usize>) -> CompiledFormula {
        match self {
            Self::True => CompiledFormula::True,
            Self::False => CompiledFormula::False,
            Self::Atom(s) => CompiledFormula::Atom(atom_ids[s]),
            Self::And(cs) => {
                CompiledFormula::And(cs.iter().map(|c| c.compile_ids(atom_ids)).collect())
            }
            Self::Or(cs) => {
                CompiledFormula::Or(cs.iter().map(|c| c.compile_ids(atom_ids)).collect())
            }
        }
    }
}

#[derive(Clone, Debug)]
enum CompiledFormula {
    True,
    False,
    Atom(usize),
    And(Vec<CompiledFormula>),
    Or(Vec<CompiledFormula>),
}

impl CompiledFormula {
    fn eval(&self, seen_atoms: &[bool]) -> bool {
        match self {
            Self::True => true,
            Self::False => false,
            Self::Atom(id) => seen_atoms[*id],
            Self::And(cs) => cs.iter().all(|c| c.eval(seen_atoms)),
            Self::Or(cs) => cs.iter().any(|c| c.eval(seen_atoms)),
        }
    }
}

/// Single SIMD-accelerated `aho-corasick` prefilter over all rules in a language (`ADR-007 §2.1`).
#[derive(Clone, Debug)]
pub struct PrefilterIndex {
    automaton: Option<AhoCorasick>,
    atom_count: usize,
    always_active: Vec<RuleId>,
    gated_rules: Vec<(RuleId, CompiledFormula)>,
}

impl PrefilterIndex {
    pub fn compile(rules: &[(RuleId, PatternExpr)]) -> Self {
        let mut atom_set = DetSet::new();
        let mut formulas = Vec::with_capacity(rules.len());
        for (rule_id, expr) in rules {
            let formula = expr.required_literals();
            formula.collect_atoms(&mut atom_set);
            formulas.push((rule_id.clone(), formula));
        }

        let atoms: Vec<String> = atom_set.into_iter().collect();
        let atom_ids: DetMap<String, usize> = atoms
            .iter()
            .enumerate()
            .map(|(i, s)| (s.clone(), i))
            .collect();

        let mut always_active = Vec::new();
        let mut gated_rules = Vec::new();
        for (rule_id, formula) in formulas {
            match formula {
                LiteralFormula::True => always_active.push(rule_id),
                LiteralFormula::False => {}
                other => gated_rules.push((rule_id, other.compile_ids(&atom_ids))),
            }
        }

        let automaton = if atoms.is_empty() {
            None
        } else {
            let mut builder = AhoCorasick::builder();
            if atoms.len() >= 4_096 {
                builder.kind(Some(aho_corasick::AhoCorasickKind::ContiguousNFA));
            }
            Some(
                builder
                    .build(&atoms)
                    .expect("Aho-Corasick prefilter compiles"),
            )
        };

        Self {
            automaton,
            atom_count: atoms.len(),
            always_active,
            gated_rules,
        }
    }

    pub fn candidate_rules(&self, file_bytes: &[u8]) -> DetSet<RuleId> {
        let mut active: DetSet<RuleId> = self.always_active.iter().cloned().collect();
        if self.gated_rules.is_empty() {
            return active;
        }

        let mut seen = vec![false; self.atom_count];
        if let Some(ref ac) = self.automaton {
            // Overlapping search guarantees substring atoms like `"ab"` and `"bc"` inside `"abc"` are both seen!
            // required_literals folds True into always_active. Every remaining
            // formula needs at least one atom, so a miss skips all evaluations.
            let mut matches = ac.find_overlapping_iter(file_bytes).peekable();
            if matches.peek().is_none() {
                return active;
            }
            for mat in matches {
                seen[mat.pattern().as_usize()] = true;
            }
        }

        for (rule_id, formula) in &self.gated_rules {
            if formula.eval(&seen) {
                active.insert(rule_id.clone());
            }
        }
        active
    }
}

/// Compact, zero-clone per-language prefilter returning `usize` indices into
/// `CompiledRulePack::rules` instead of cloning `RuleId` strings or `PatternExpr` trees.
/// Uses an inverted atom -> rule-index list so per-file candidate evaluation scales with
/// matched atoms instead of linearly scanning all 20k rules.
#[derive(Clone, Debug)]
pub(crate) struct IndexedPrefilter {
    automaton: Option<AhoCorasick>,
    atom_count: usize,
    always_active: Vec<usize>,
    gated_rules: Vec<(usize, CompiledFormula)>,
    atom_to_gated: Vec<Vec<usize>>,
}

impl IndexedPrefilter {
    pub(crate) fn compile_borrowed<'a>(
        rules: impl IntoIterator<Item = (usize, Option<&'a PatternExpr>)>,
    ) -> Self {
        let mut atom_set = DetSet::new();
        let mut formulas: Vec<(usize, LiteralFormula)> = Vec::new();
        for (rule_idx, expr_opt) in rules {
            let formula = expr_opt
                .map(PatternExpr::required_literals)
                .unwrap_or(LiteralFormula::True);
            formula.collect_atoms(&mut atom_set);
            formulas.push((rule_idx, formula));
        }

        let atoms: Vec<String> = atom_set.into_iter().collect();
        let atom_ids: DetMap<String, usize> = atoms
            .iter()
            .enumerate()
            .map(|(i, s)| (s.clone(), i))
            .collect();

        let mut always_active = Vec::new();
        let mut gated_rules = Vec::new();
        let mut atom_to_gated = vec![Vec::new(); atoms.len()];
        for (rule_idx, formula) in formulas {
            match formula {
                LiteralFormula::True => always_active.push(rule_idx),
                LiteralFormula::False => {}
                other => {
                    let compiled = other.compile_ids(&atom_ids);
                    let gated_pos = gated_rules.len();
                    let mut ref_atoms = Vec::new();
                    collect_compiled_atoms(&compiled, &mut ref_atoms);
                    ref_atoms.sort_unstable();
                    ref_atoms.dedup();
                    for aid in ref_atoms {
                        atom_to_gated[aid].push(gated_pos);
                    }
                    gated_rules.push((rule_idx, compiled));
                }
            }
        }

        let automaton = if atoms.is_empty() {
            None
        } else {
            let mut builder = AhoCorasick::builder();
            if atoms.len() >= 4_096 {
                builder.kind(Some(aho_corasick::AhoCorasickKind::ContiguousNFA));
            }
            Some(
                builder
                    .build(&atoms)
                    .expect("Aho-Corasick indexed prefilter compiles"),
            )
        };

        Self {
            automaton,
            atom_count: atoms.len(),
            always_active,
            gated_rules,
            atom_to_gated,
        }
    }

    pub(crate) fn candidate_indices(&self, file_bytes: &[u8]) -> Vec<usize> {
        let mut active = self.always_active.clone();
        if self.gated_rules.is_empty() {
            return active;
        }
        let Some(ref ac) = self.automaton else {
            return active;
        };
        let mut seen = vec![false; self.atom_count];
        let mut hit_atoms = Vec::new();
        for mat in ac.find_overlapping_iter(file_bytes) {
            let id = mat.pattern().as_usize();
            if !seen[id] {
                seen[id] = true;
                hit_atoms.push(id);
            }
        }
        if hit_atoms.is_empty() {
            return active;
        }
        let mut touched_gated = Vec::new();
        for aid in hit_atoms {
            touched_gated.extend_from_slice(&self.atom_to_gated[aid]);
        }
        touched_gated.sort_unstable();
        touched_gated.dedup();
        for gated_pos in touched_gated {
            let (rule_idx, ref formula) = self.gated_rules[gated_pos];
            if formula.eval(&seen) {
                active.push(rule_idx);
            }
        }
        active.sort_unstable();
        active.dedup();
        active
    }
}

fn collect_compiled_atoms(formula: &CompiledFormula, out: &mut Vec<usize>) {
    match formula {
        CompiledFormula::True | CompiledFormula::False => {}
        CompiledFormula::Atom(id) => out.push(*id),
        CompiledFormula::And(cs) | CompiledFormula::Or(cs) => {
            for c in cs {
                collect_compiled_atoms(c, out);
            }
        }
    }
}
