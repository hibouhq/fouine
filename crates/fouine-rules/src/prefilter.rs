#![forbid(unsafe_code)]

use std::collections::VecDeque;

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

fn try_parse_qualified_upper_type(rest: &str) -> Option<(&str, usize)> {
    let bytes = rest.as_bytes();
    let mut pos = 0usize;
    let mut dots = 0usize;
    let mut last_seg;
    loop {
        let start = pos;
        if pos >= bytes.len() || !(bytes[pos].is_ascii_alphabetic() || bytes[pos] == b'_') {
            return None;
        }
        let seg_first = bytes[pos];
        while pos < bytes.len() && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
            pos += 1;
        }
        last_seg = &rest[start..pos];
        if pos < bytes.len() && bytes[pos] == b'.' {
            if !seg_first.is_ascii_lowercase() {
                return None;
            }
            dots += 1;
            pos += 1;
        } else {
            break;
        }
    }
    if dots == 0
        || last_seg.len() < 2
        || !last_seg
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_uppercase())
    {
        return None;
    }
    Some((last_seg, pos))
}

fn try_parse_qualified_type_metavar(rest: &str) -> Option<(&str, usize)> {
    let (last_seg, after_ty) = try_parse_qualified_upper_type(rest)?;
    let bytes = rest.as_bytes();
    let mut pos = after_ty;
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
            // Qualified type declaration or static/constructor call (`java.sql.Statement $S`,
            // `java.security.MessageDigest.getInstance(...)`, `new java.util.Random(...)`):
            // omit lowercase package prefixes so imported short types pass prefiltering.
            if cur.is_empty()
                && (i == 0 || !matches!(bytes[i - 1], b'.' | b':'))
                && ch.is_ascii_lowercase()
            {
                if let Some((short_ty, consumed)) = try_parse_qualified_type_metavar(&snippet[i..])
                {
                    if short_ty.len() >= 2 {
                        literals.push(short_ty.to_string());
                    }
                    i += consumed;
                    continue;
                }
                if let Some((short_ty, consumed)) = try_parse_qualified_upper_type(&snippet[i..]) {
                    literals.push(short_ty.to_string());
                    i += consumed;
                    continue;
                }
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

    pub(crate) fn required_literals_ref(&self) -> LiteralFormulaRef<'_> {
        match self {
            Self::Any | Self::Not(_) => LiteralFormulaRef::True,
            Self::Literal(s) if s.is_empty() => LiteralFormulaRef::True,
            Self::Literal(s) => LiteralFormulaRef::Atom(s.as_str()),
            Self::And(children) => {
                let mut reduced = Vec::new();
                for c in children {
                    match c.required_literals_ref() {
                        LiteralFormulaRef::True => {}
                        LiteralFormulaRef::False => return LiteralFormulaRef::False,
                        other => reduced.push(other),
                    }
                }
                match reduced.len() {
                    0 => LiteralFormulaRef::True,
                    1 => reduced.into_iter().next().unwrap(),
                    _ => LiteralFormulaRef::And(reduced),
                }
            }
            Self::Or(children) => {
                if children.is_empty() {
                    return LiteralFormulaRef::False;
                }
                let mut reduced = Vec::new();
                for c in children {
                    match c.required_literals_ref() {
                        LiteralFormulaRef::True => return LiteralFormulaRef::True,
                        LiteralFormulaRef::False => {}
                        other => reduced.push(other),
                    }
                }
                match reduced.len() {
                    0 => LiteralFormulaRef::False,
                    1 => reduced.into_iter().next().unwrap(),
                    _ => LiteralFormulaRef::Or(reduced),
                }
            }
        }
    }
}

pub(crate) enum LiteralFormulaRef<'a> {
    True,
    False,
    Atom(&'a str),
    And(Vec<LiteralFormulaRef<'a>>),
    Or(Vec<LiteralFormulaRef<'a>>),
}

impl<'a> LiteralFormulaRef<'a> {
    fn collect_atoms_ref(&self, out: &mut Vec<&'a str>) {
        match self {
            Self::True | Self::False => {}
            Self::Atom(s) => {
                if !s.is_empty() {
                    out.push(*s);
                }
            }
            Self::And(cs) | Self::Or(cs) => {
                for c in cs {
                    c.collect_atoms_ref(out);
                }
            }
        }
    }

    fn compile_ids_sorted(&self, sorted_atoms: &[&str]) -> CompiledFormula {
        match self {
            Self::True => CompiledFormula::True,
            Self::False => CompiledFormula::False,
            Self::Atom(s) => CompiledFormula::Atom(
                sorted_atoms
                    .binary_search(s)
                    .expect("atom present in sorted table"),
            ),
            Self::And(cs) => CompiledFormula::And(
                cs.iter()
                    .map(|c| c.compile_ids_sorted(sorted_atoms))
                    .collect(),
            ),
            Self::Or(cs) => CompiledFormula::Or(
                cs.iter()
                    .map(|c| c.compile_ids_sorted(sorted_atoms))
                    .collect(),
            ),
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
                if !s.is_empty() {
                    out.insert(s.clone());
                }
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

const NONE_ATOM: u32 = u32::MAX;

/// Linear-time Aho-Corasick automaton built directly from strictly sorted, non-empty atoms.
/// Avoids `aho-corasick`'s `Remapper::remap` O(S²/M) state-shuffling cliff on large shared-prefix
/// rule packs while keeping a fast 2-level dense lookup table for depths 0 and 1.
#[derive(Clone, Debug)]
pub(crate) struct FlatAtomAutomaton {
    atom_count: usize,
    num_dense: usize,
    dense: Vec<u32>,
    edge_start: Vec<u32>,
    edge_len: Vec<u16>,
    edge_bytes: Vec<u8>,
    edge_next: Vec<u32>,
    fail: Vec<u32>,
    match_atom: Vec<u32>,
    output_link: Vec<u32>,
    first_output: Vec<u32>,
}

impl FlatAtomAutomaton {
    pub(crate) fn from_sorted_atoms(atoms: &[&str]) -> Option<Self> {
        let byte_slices: Vec<&[u8]> = atoms.iter().map(|s| s.as_bytes()).collect();
        Self::from_sorted_atom_bytes(&byte_slices)
    }

    pub(crate) fn from_sorted_atom_bytes(atoms: &[&[u8]]) -> Option<Self> {
        if atoms.is_empty() {
            return None;
        }
        if atoms.iter().any(|s| s.is_empty()) || !atoms.windows(2).all(|w| w[0] < w[1]) {
            return None;
        }

        let mut total_bytes = 0usize;
        for a in atoms {
            total_bytes = total_bytes.saturating_add(a.len());
        }
        let est_states = total_bytes.saturating_add(1);

        let mut edge_start: Vec<u32> = Vec::with_capacity(est_states);
        let mut edge_len: Vec<u16> = Vec::with_capacity(est_states);
        let mut edge_bytes: Vec<u8> = Vec::with_capacity(total_bytes);
        let mut edge_next: Vec<u32> = Vec::with_capacity(total_bytes);
        let mut match_atom: Vec<u32> = Vec::with_capacity(est_states);

        // State 0 is the root.
        edge_start.push(0);
        edge_len.push(0);
        match_atom.push(NONE_ATOM);

        // Group sorted atoms by first byte to count root degree and pre-allocate depth-1 states.
        let mut root_groups: Vec<(u8, usize, usize)> = Vec::new();
        let mut i = 0usize;
        while i < atoms.len() {
            let b = atoms[i][0];
            let lo = i;
            while i < atoms.len() && atoms[i][0] == b {
                i += 1;
            }
            root_groups.push((b, lo, i));
        }

        let root_deg = root_groups.len();
        let num_dense = 1 + root_deg;
        let mut dense = vec![0u32; num_dense * 256];
        let mut queue: VecDeque<(u32, usize, usize, usize)> = VecDeque::with_capacity(root_deg);

        edge_start[0] = 0;
        edge_len[0] = root_deg as u16;
        for (idx, &(b, lo, hi)) in root_groups.iter().enumerate() {
            let child_id = (1 + idx) as u32;
            edge_start.push(0);
            edge_len.push(0);
            match_atom.push(NONE_ATOM);
            edge_bytes.push(b);
            edge_next.push(child_id);
            dense[usize::from(b)] = child_id;
            queue.push_back((child_id, 1, lo, hi));
        }

        // Build trie iteratively in BFS order so state IDs 1..num_states are depth-ordered.
        while let Some((sid, depth, mut lo, hi)) = queue.pop_front() {
            if lo < hi && atoms[lo].len() == depth {
                match_atom[sid as usize] = u32::try_from(lo).expect("atom index fits u32");
                lo += 1;
            }
            let es = u32::try_from(edge_bytes.len()).expect("edge offset fits u32");
            let mut count = 0u16;
            let mut cur = lo;
            while cur < hi {
                let b = atoms[cur][depth];
                let seg_lo = cur;
                while cur < hi && atoms[cur][depth] == b {
                    cur += 1;
                }
                let child_id = u32::try_from(edge_start.len()).expect("state index fits u32");
                edge_start.push(0);
                edge_len.push(0);
                match_atom.push(NONE_ATOM);
                edge_bytes.push(b);
                edge_next.push(child_id);
                queue.push_back((child_id, depth + 1, seg_lo, cur));
                count += 1;
            }
            edge_start[sid as usize] = es;
            edge_len[sid as usize] = count;
        }

        let num_states = edge_start.len();
        let mut fail = vec![0u32; num_states];
        let mut output_link = vec![0u32; num_states];
        let mut first_output = vec![0u32; num_states];

        // Pre-bake depth-1 dense rows (copy root row, then overlay depth-1 outgoing edges).
        for s in 1..num_dense {
            fail[s] = 0;
            output_link[s] = 0;
            first_output[s] = if match_atom[s] != NONE_ATOM {
                s as u32
            } else {
                0
            };
            dense.copy_within(0..256, s * 256);
            let es = edge_start[s] as usize;
            let ee = es + usize::from(edge_len[s]);
            for idx in es..ee {
                dense[s * 256 + usize::from(edge_bytes[idx])] = edge_next[idx];
            }
        }

        // Compute failure and dictionary-suffix links in a single linear BFS pass.
        for u in 1..num_states {
            let es = edge_start[u] as usize;
            let ee = es + usize::from(edge_len[u]);
            let u_fail = fail[u];
            for idx in es..ee {
                let b = edge_bytes[idx];
                let v = edge_next[idx];
                let mut f = u_fail;
                let fail_v = loop {
                    let fu = f as usize;
                    if fu < num_dense {
                        break dense[fu * 256 + usize::from(b)];
                    }
                    if let Some(nxt) =
                        find_sorted_edge(&edge_start, &edge_len, &edge_bytes, &edge_next, fu, b)
                    {
                        break nxt;
                    }
                    f = fail[fu];
                };
                let vu = v as usize;
                fail[vu] = fail_v;
                let out_link = first_output[fail_v as usize];
                output_link[vu] = out_link;
                first_output[vu] = if match_atom[vu] != NONE_ATOM {
                    v
                } else {
                    out_link
                };
            }
        }

        Some(Self {
            atom_count: atoms.len(),
            num_dense,
            dense,
            edge_start,
            edge_len,
            edge_bytes,
            edge_next,
            fail,
            match_atom,
            output_link,
            first_output,
        })
    }

    #[inline]
    fn step(&self, mut state: u32, b: u8) -> u32 {
        loop {
            let su = state as usize;
            if su < self.num_dense {
                return self.dense[su * 256 + usize::from(b)];
            }
            if let Some(nxt) = find_sorted_edge(
                &self.edge_start,
                &self.edge_len,
                &self.edge_bytes,
                &self.edge_next,
                su,
                b,
            ) {
                return nxt;
            }
            state = self.fail[su];
        }
    }

    pub(crate) fn collect_seen(
        &self,
        haystack: &[u8],
        seen: &mut [bool],
        hit_atoms: &mut Vec<usize>,
    ) {
        let mut state = 0u32;
        for &b in haystack {
            state = self.step(state, b);
            let mut out = self.first_output[state as usize];
            while out != 0 {
                let aid = self.match_atom[out as usize] as usize;
                if !seen[aid] {
                    seen[aid] = true;
                    hit_atoms.push(aid);
                }
                out = self.output_link[out as usize];
            }
        }
    }

    pub(crate) fn unique_hits(&self, haystack: &[u8]) -> Vec<usize> {
        let mut seen = vec![false; self.atom_count];
        let mut hits = Vec::new();
        self.collect_seen(haystack, &mut seen, &mut hits);
        hits
    }
}

#[inline]
fn find_sorted_edge(
    edge_start: &[u32],
    edge_len: &[u16],
    edge_bytes: &[u8],
    edge_next: &[u32],
    state: usize,
    b: u8,
) -> Option<u32> {
    let start = edge_start[state] as usize;
    let len = usize::from(edge_len[state]);
    if len == 0 {
        return None;
    }
    let slice = &edge_bytes[start..start + len];
    if len <= 8 {
        for (off, &eb) in slice.iter().enumerate() {
            if eb == b {
                return Some(edge_next[start + off]);
            }
            if eb > b {
                return None;
            }
        }
        None
    } else {
        slice
            .binary_search(&b)
            .ok()
            .map(|off| edge_next[start + off])
    }
}

/// Single linear-time multi-literal prefilter over all rules in a language (`ADR-007 §2.1`).
#[derive(Clone, Debug)]
pub struct PrefilterIndex {
    automaton: Option<FlatAtomAutomaton>,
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

        let atom_refs: Vec<&str> = atoms.iter().map(String::as_str).collect();
        let automaton = FlatAtomAutomaton::from_sorted_atoms(&atom_refs);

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
        let mut hit_atoms = Vec::new();
        if let Some(ref ac) = self.automaton {
            // Overlapping search guarantees substring atoms like `"ab"` and `"bc"` inside `"abc"` are both seen!
            // required_literals folds True into always_active. Every remaining
            // formula needs at least one atom, so a miss skips all evaluations.
            ac.collect_seen(file_bytes, &mut seen, &mut hit_atoms);
            if hit_atoms.is_empty() {
                return active;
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
    automaton: Option<FlatAtomAutomaton>,
    atom_count: usize,
    always_active: Vec<usize>,
    gated_rules: Vec<(usize, CompiledFormula)>,
    atom_to_gated: Vec<Vec<usize>>,
}

impl IndexedPrefilter {
    pub(crate) fn compile_borrowed<'a>(
        rules: impl IntoIterator<Item = (usize, Option<&'a PatternExpr>)>,
    ) -> Self {
        let mut atoms: Vec<&'a str> = Vec::new();
        let mut formulas: Vec<(usize, LiteralFormulaRef<'a>)> = Vec::new();
        for (rule_idx, expr_opt) in rules {
            let formula = expr_opt
                .map(PatternExpr::required_literals_ref)
                .unwrap_or(LiteralFormulaRef::True);
            formula.collect_atoms_ref(&mut atoms);
            formulas.push((rule_idx, formula));
        }

        atoms.sort_unstable();
        atoms.dedup();

        let mut always_active = Vec::new();
        let mut gated_rules = Vec::new();
        let mut atom_to_gated = vec![Vec::new(); atoms.len()];
        for (rule_idx, formula) in formulas {
            match formula {
                LiteralFormulaRef::True => always_active.push(rule_idx),
                LiteralFormulaRef::False => {}
                other => {
                    let compiled = other.compile_ids_sorted(&atoms);
                    let gated_pos = gated_rules.len();
                    let mut ref_atoms = Vec::new();
                    select_trigger_atoms(&compiled, &atoms, &mut ref_atoms);
                    ref_atoms.sort_unstable();
                    ref_atoms.dedup();
                    for aid in ref_atoms {
                        atom_to_gated[aid].push(gated_pos);
                    }
                    gated_rules.push((rule_idx, compiled));
                }
            }
        }

        let automaton = FlatAtomAutomaton::from_sorted_atoms(&atoms);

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
        ac.collect_seen(file_bytes, &mut seen, &mut hit_atoms);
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

fn select_trigger_atoms(formula: &CompiledFormula, atoms: &[&str], out: &mut Vec<usize>) {
    match formula {
        CompiledFormula::True | CompiledFormula::False => {}
        CompiledFormula::Atom(id) => out.push(*id),
        CompiledFormula::Or(cs) => {
            for c in cs {
                select_trigger_atoms(c, atoms, out);
            }
        }
        CompiledFormula::And(cs) => {
            let mut best: Option<(usize, usize, Vec<usize>)> = None;
            for c in cs {
                let mut cand = Vec::new();
                select_trigger_atoms(c, atoms, &mut cand);
                cand.sort_unstable();
                cand.dedup();
                if cand.is_empty() {
                    continue;
                }
                let min_len = cand.iter().map(|&id| atoms[id].len()).min().unwrap_or(0);
                let cand_len = cand.len();
                let replace = match &best {
                    None => true,
                    Some((best_min_len, best_len, _)) => {
                        min_len > *best_min_len
                            || (min_len == *best_min_len && cand_len < *best_len)
                    }
                };
                if replace {
                    best = Some((min_len, cand_len, cand));
                }
            }
            if let Some((_, _, chosen)) = best {
                out.extend(chosen);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_matches_aho_corasick(raw_atoms: &[&str], haystacks: &[&[u8]]) {
        let mut sorted: Vec<&str> = raw_atoms.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let flat = FlatAtomAutomaton::from_sorted_atoms(&sorted).expect("non-empty atoms");
        let ac = aho_corasick::AhoCorasick::new(&sorted).expect("ac builds");
        for &hay in haystacks {
            let mut got = flat.unique_hits(hay);
            got.sort_unstable();
            let mut want: Vec<usize> = ac
                .find_overlapping_iter(hay)
                .map(|m| m.pattern().as_usize())
                .collect();
            want.sort_unstable();
            want.dedup();
            assert_eq!(
                got,
                want,
                "mismatch for haystack {:?}",
                String::from_utf8_lossy(hay)
            );
        }
    }

    #[test]
    fn flat_atom_automaton_matches_aho_corasick_on_overlapping_utf8_and_shared_prefix() {
        assert_matches_aho_corasick(
            &["a", "ab", "bc", "abc", "bcd", "abcd", "d", "xbcd", "bcdx"],
            &[b"", b"a", b"ab", b"abc", b"abcd", b"xbcdx", b"zzabcdzxbcdx"],
        );
        assert_matches_aho_corasick(
            &["é", "éà", "àç", "café", "αβ", "βγ", "αβγ"],
            &[
                "caféàç".as_bytes(),
                "αβγ".as_bytes(),
                "plain ascii".as_bytes(),
            ],
        );
        let probes: Vec<String> = (0..5_000).map(|i| format!("probe{i}")).collect();
        let probe_refs: Vec<&str> = probes.iter().map(String::as_str).collect();
        assert_matches_aho_corasick(
            &probe_refs,
            &[
                b"package main\nfunc f() { probe0(); probe4999(); probe123(); }\n",
                b"package main\nfunc f() { safe(); }\n",
            ],
        );
    }

    #[test]
    fn indexed_prefilter_trigger_selection_matches_brute_force_eval() {
        let e0 = PatternExpr::And(vec![
            PatternExpr::Literal("new".into()),
            PatternExpr::Literal("SuperSpecificToken".into()),
        ]);
        let e1 = PatternExpr::And(vec![
            PatternExpr::Literal("curl".into()),
            PatternExpr::Or(vec![
                PatternExpr::Literal("insecureFlag".into()),
                PatternExpr::Literal("skipTlsVerify".into()),
            ]),
        ]);
        let e2 = PatternExpr::And(vec![
            PatternExpr::Literal("import".into()),
            PatternExpr::Literal("crypto/md5".into()),
        ]);
        let e3 = PatternExpr::Any;
        let exprs = [e0, e1, e2, e3];
        let indexed =
            IndexedPrefilter::compile_borrowed(exprs.iter().enumerate().map(|(i, e)| (i, Some(e))));
        // Verify "new", "curl", and "import" alone do NOT trigger the And-gated rules via atom_to_gated.
        let haystacks: [&[u8]; 5] = [
            b"new foo(); curl http://example.com; import os",
            b"new SuperSpecificToken()",
            b"curl --skipTlsVerify",
            b"import crypto/md5",
            b"new SuperSpecificToken(); curl insecureFlag; import crypto/md5",
        ];
        let full = PrefilterIndex::compile(
            &exprs
                .iter()
                .enumerate()
                .map(|(i, e)| (RuleId::new(format!("R-{i}")), e.clone()))
                .collect::<Vec<_>>(),
        );
        for hay in haystacks {
            let mut got = indexed.candidate_indices(hay);
            got.sort_unstable();
            let mut want: Vec<usize> = full
                .candidate_rules(hay)
                .into_iter()
                .map(|rid| rid.as_str()[2..].parse::<usize>().unwrap())
                .collect();
            want.sort_unstable();
            assert_eq!(got, want, "mismatch for {:?}", String::from_utf8_lossy(hay));
        }
        assert!(
            FlatAtomAutomaton::from_sorted_atom_bytes(&[b"z", b"a"]).is_none(),
            "unsorted atoms must return None instead of panicking"
        );
        assert!(
            FlatAtomAutomaton::from_sorted_atom_bytes(&[b""]).is_none(),
            "empty atom must return None instead of panicking"
        );
    }
}
