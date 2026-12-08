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
            // Skip typed metavariable `(TypeName $VAR)` completely so `TypeName` is never
            // required as a literal in files where the variable type is declared elsewhere!
            if ch == '('
                && let Some(close_rel) = snippet[i + 1..].find(')')
            {
                let inner = snippet[i + 1..i + 1 + close_rel].trim();
                let parts: Vec<&str> = inner.split_whitespace().collect();
                if parts.len() == 2
                    && parts[1].starts_with('$')
                    && parts[0]
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == ':')
                {
                    if !cur.is_empty() {
                        literals.push(std::mem::take(&mut cur));
                    }
                    i += close_rel + 2;
                    continue;
                }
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
            Some(
                AhoCorasick::builder()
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
            for mat in ac.find_overlapping_iter(file_bytes) {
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
