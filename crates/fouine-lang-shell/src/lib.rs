#![forbid(unsafe_code)]

//! Standalone `tree-sitter-bash` frontend and cross-layer host→shell context analyzer (`ADR-022`).
//!
//! Shared across standalone shell scripts (`ShellFrontend`) and embedded scripts inside
//! Dockerfiles, GitHub Actions workflows, and GitLab CI configs (`fouine-iac`). Emits declarative
//! `ShellIssue` `ResourceNode`s (`dynamic_eval`, `host_tainted_command`, `undefined_variable`,
//! `posix_bashism`) with zero hardcoded rule IDs.

use std::borrow::Cow;

use tree_sitter::{Node, Parser};

use fouine_core::{
    ContentDigest, DetMap, DetSet, FileId, RepoPath, SkipReason, SuppressionPolicy,
    extract_suppressions,
};
use fouine_ir::{
    EmbeddedScriptTarget, EmbeddedSnippet, ExtractionInput, FileSpan, ImportScope,
    LanguageFrontend, LanguageId, OriginSpan, ResourceNode, ShellDialect, SourceSpan, SpanTable,
    UnitFacts,
    script::{
        find_gha_env_expressions, find_untrusted_gha_expressions, mask_gha_expressions_same_len,
        resolve_standalone_script,
    },
};

pub const BUILTIN_SHELL_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "PWD",
    "OLDPWD",
    "TMPDIR",
    "TERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "IFS",
    "OPTIND",
    "OPTARG",
    "LINENO",
    "PPID",
    "UID",
    "EUID",
    "GROUPS",
    "HOSTNAME",
    "HOSTTYPE",
    "OSTYPE",
    "MACHTYPE",
    "SHLVL",
    "RANDOM",
    "SECONDS",
    "EPOCHSECONDS",
    "EPOCHREALTIME",
    "BASH",
    "BASH_VERSION",
    "BASH_VERSINFO",
    "BASH_SOURCE",
    "BASH_REMATCH",
    "BASH_SUBSHELL",
    "PIPESTATUS",
    "FUNCNAME",
    "REPLY",
    "MAPFILE",
    "ZSH_VERSION",
    "KSH_VERSION",
    "DEBIAN_FRONTEND",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "FTP_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "all_proxy",
    "ftp_proxy",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
];

/// Host-layer scope, dialect, and taint context passed into shell AST analysis.
#[derive(Clone, Debug, Default)]
pub struct HostScriptContext {
    pub host_path: Option<RepoPath>,
    pub dialect: Option<ShellDialect>,
    pub explicit_dialect: bool,
    pub default_pipefail: bool,
    pub closed_host_env: bool,
    pub defined_env: DetSet<String>,
    pub allowed_env_prefixes: Vec<String>,
    /// Variables declared in an outer/sibling host scope that are NOT in scope here.
    pub out_of_scope_vars: DetMap<String, (String, Option<FileSpan>)>,
    /// Host environment variables tainted by untrusted external inputs.
    pub tainted_env: DetMap<String, (String, Option<FileSpan>)>,
}

/// Extracted factual summary and `ShellIssue` resource nodes for a shell snippet or file.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ShellAnalysisReport {
    pub has_curl_pipe_shell: bool,
    pub has_unquoted_eval: bool,
    pub has_untrusted_gha_expr: bool,
    pub has_pipeline_without_pipefail: bool,
    pub has_external_source: bool,
    pub command_count: usize,
    pub defined_vars: DetSet<String>,
    pub github_env_exports: DetSet<String>,
    pub writes_dynamic_github_env: bool,
    pub issue_nodes: Vec<ResourceNode>,
}

/// `tree-sitter-bash` `LanguageFrontend` for standalone `.sh`/`.bash`/`.zsh`/`.ksh`/`.dash`/`.ash`
/// and shebang-identified shell scripts (`ADR-022`).
pub struct ShellFrontend;

pub fn tree_sitter_language() -> tree_sitter::Language {
    tree_sitter_bash::LANGUAGE.into()
}

impl LanguageFrontend for ShellFrontend {
    fn language_id(&self) -> LanguageId {
        LanguageId::Shell
    }

    fn grammar_version(&self) -> &'static str {
        "tree-sitter-bash-0.23"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["sh", "bash", "zsh", "ksh", "dash", "ash"]
    }

    fn cost_weight(&self) -> u64 {
        1
    }

    fn extract_unit_facts(&self, input: &ExtractionInput<'_>) -> UnitFacts {
        if input.normalized_source.len() > input.limits.max_file_bytes {
            return skipped_unit(input, SkipReason::TooLarge);
        }

        let src = input.normalized_source;
        let (dialect, explicit_dialect, default_pipefail) =
            match resolve_standalone_script(input.path, Some(src)) {
                Some(EmbeddedScriptTarget::Shell {
                    dialect,
                    explicit_dialect,
                    default_pipefail,
                }) => (dialect, explicit_dialect, default_pipefail),
                _ => (ShellDialect::PosixSh, false, false),
            };

        let snippet = EmbeddedSnippet::identity(LanguageId::Shell, Some(dialect), src);
        let host = HostScriptContext {
            host_path: Some(input.path.clone()),
            dialect: Some(dialect),
            explicit_dialect,
            default_pipefail,
            closed_host_env: false,
            defined_env: DetSet::new(),
            allowed_env_prefixes: Vec::new(),
            out_of_scope_vars: DetMap::new(),
            tainted_env: DetMap::new(),
        };
        let Some(report) =
            try_analyze_shell_with_context(&snippet, &host, input.limits.max_graph_nodes)
        else {
            return skipped_unit(input, SkipReason::ParseError);
        };

        let sup = extract_suppressions(
            src,
            input.known_rule_ids,
            SuppressionPolicy::RequireJustification,
        );
        UnitFacts {
            file_id: FileId::from_path(input.path),
            path: input.path.clone(),
            language: LanguageId::Shell,
            content_digest: ContentDigest::hash("fouine.src.v1", &[src.as_bytes()]),
            declarations: Vec::new(),
            imports: ImportScope::default(),
            callables: DetMap::new(),
            resources: report.issue_nodes,
            suppressions: sup.records,
            invalid_suppression_lines: sup
                .invalid_notices
                .into_iter()
                .map(|n| (n.line, n.message))
                .collect(),
            ast_findings: Vec::new(),
            spans: SpanTable::default(),
            skipped: None,
            boundary_notices: Vec::new(),
        }
    }
}

fn skipped_unit(input: &ExtractionInput<'_>, reason: SkipReason) -> UnitFacts {
    UnitFacts {
        file_id: FileId::from_path(input.path),
        path: input.path.clone(),
        language: LanguageId::Shell,
        content_digest: ContentDigest::hash("fouine.src.v1", &[input.normalized_source.as_bytes()]),
        declarations: Vec::new(),
        imports: ImportScope::default(),
        callables: DetMap::new(),
        resources: Vec::new(),
        suppressions: Vec::new(),
        invalid_suppression_lines: Vec::new(),
        ast_findings: Vec::new(),
        spans: SpanTable::default(),
        skipped: Some(reason),
        boundary_notices: Vec::new(),
    }
}

#[inline]
fn is_shell_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

#[inline]
fn is_builtin_var(name: &str) -> bool {
    BUILTIN_SHELL_VARS.contains(&name)
}

#[inline]
fn is_shell_binary(word: &str) -> bool {
    let base = word.rsplit('/').next().unwrap_or(word);
    matches!(base, "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh")
}

#[inline]
fn is_downloader_binary(word: &str) -> bool {
    let base = word.rsplit('/').next().unwrap_or(word);
    matches!(base, "curl" | "wget")
}

fn node_text<'a>(node: Node<'_>, src: &'a str) -> &'a str {
    src.get(node.start_byte()..node.end_byte()).unwrap_or("")
}

fn unquote_shell_token(tok: &str) -> &str {
    let t = tok.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

fn build_line_starts(src: &str) -> Vec<u32> {
    let mut starts = vec![0u32];
    for (i, &b) in src.as_bytes().iter().enumerate() {
        if b == b'\n'
            && let Ok(next) = u32::try_from(i + 1)
        {
            starts.push(next);
        }
    }
    starts
}

fn line_number_with_starts(line_starts: &[u32], src_len: usize, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(src_len);
    line_starts.partition_point(|&s| (s as usize) <= clamped)
}

/// Checks whether a byte range lies inside any `comment` CST node.
fn is_inside_comment(offset: usize, comment_ranges: &[(usize, usize)]) -> bool {
    let idx = comment_ranges.partition_point(|&(s, _)| s <= offset);
    idx > 0 && offset < comment_ranges[idx - 1].1
}

/// Checks whether a byte offset is enclosed in a double-quoted `string` or `[[ ... ]]` `test_command`.
fn is_quoted_or_double_bracket(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "string" | "raw_string" | "test_command" => return true,
            "command" | "pipeline" | "list" | "program" | "compound_statement" => return false,
            _ => node = parent,
        }
    }
    false
}

/// Checks whether a variable expansion is guarded by a default/alternate operator or existence test.
fn is_guarded_expansion(node: Node<'_>, src: &str) -> bool {
    if node.kind() == "expansion" {
        let txt = node_text(node, src);
        // `${VAR:-...}`, `${VAR-...}`, `${VAR:=...}`, `${VAR=...}`, `${VAR:+...}`, `${VAR+...}`, `${VAR:?...}`, `${VAR?...}`
        if let Some(inner) = txt.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
            let ident_end = inner
                .bytes()
                .position(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
                .unwrap_or(inner.len());
            let rest = &inner[ident_end..];
            if rest.starts_with(":-")
                || rest.starts_with('-')
                || rest.starts_with(":=")
                || rest.starts_with('=')
                || rest.starts_with(":+")
                || rest.starts_with('+')
                || rest.starts_with(":?")
                || rest.starts_with('?')
            {
                return true;
            }
        }
    }
    // Check `[ -z "$VAR" ]`, `[ -n "$VAR" ]`, `[ -v VAR ]`, `[[ -z "$VAR" ]]`, `test -z "$VAR"`.
    // Only treat `command` nodes as existence guards when the command is `[` or `test`.
    let mut cur = node;
    while let Some(parent) = cur.parent() {
        match parent.kind() {
            "unary_expression" => {
                if let Some(op) = parent.child(0)
                    && matches!(node_text(op, src), "-z" | "-n" | "-v")
                {
                    return true;
                }
            }
            "test_command" => {
                let ptext = node_text(parent, src);
                if ptext.contains("-z ")
                    || ptext.contains("-n ")
                    || ptext.contains("-v ")
                    || ptext.contains("-z\t")
                    || ptext.contains("-n\t")
                    || ptext.contains("-v\t")
                {
                    return true;
                }
                break;
            }
            "command" => {
                let (cmd_opt, _) = command_name_and_args(parent, src);
                if let Some(cmd_name) = cmd_opt {
                    let base = cmd_name.rsplit('/').next().unwrap_or(cmd_name);
                    if matches!(base, "[" | "test") {
                        let ptext = node_text(parent, src);
                        if ptext.contains("-z ")
                            || ptext.contains("-n ")
                            || ptext.contains("-v ")
                            || ptext.contains("-z\t")
                            || ptext.contains("-n\t")
                            || ptext.contains("-v\t")
                        {
                            return true;
                        }
                    }
                }
                break;
            }
            _ => {}
        }
        cur = parent;
    }
    false
}

/// Extracts the variable name referenced by a `simple_expansion` or `expansion` node.
fn expansion_var_name<'a>(node: Node<'_>, src: &'a str) -> Option<&'a str> {
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        if ch.kind() == "variable_name" {
            let name = node_text(ch, src);
            if is_shell_ident(name) {
                return Some(name);
            }
        } else if ch.kind() == "special_variable_name" {
            return None;
        }
    }
    let txt = node_text(node, src);
    let inner = if let Some(r) = txt.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        r.strip_prefix('#').unwrap_or(r)
    } else {
        txt.strip_prefix('$')?
    };
    let end = inner
        .bytes()
        .position(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
        .unwrap_or(inner.len());
    let name = &inner[..end];
    if is_shell_ident(name) {
        Some(name)
    } else {
        None
    }
}

/// Collects all variable names referenced inside a subtree iteratively (skipping single-quoted strings and comments).
fn collect_referenced_vars(root: Node<'_>, src: &str, out: &mut Vec<(String, SourceSpan, bool)>) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "raw_string" || node.kind() == "comment" {
            continue;
        }
        if matches!(node.kind(), "simple_expansion" | "expansion") {
            if let Some(name) = expansion_var_name(node, src) {
                let span = SourceSpan::new(node.start_byte() as u32, node.end_byte() as u32);
                let guarded = is_guarded_expansion(node, src);
                out.push((name.to_string(), span, guarded));
            }
            // Still descend into default-value bodies of `${FOO:-$BAR}` so `$BAR` is visited.
            if node.kind() == "expansion" {
                for i in (0..node.child_count()).rev() {
                    if let Some(ch) = node.child(i)
                        && ch.kind() != "variable_name"
                        && ch.kind() != "special_variable_name"
                    {
                        stack.push(ch);
                    }
                }
            }
            continue;
        }
        for i in (0..node.child_count()).rev() {
            if let Some(ch) = node.child(i) {
                stack.push(ch);
            }
        }
    }
}

fn find_first_tainted_ref(
    root: Node<'_>,
    src: &str,
    tainted: &DetMap<String, (String, Option<FileSpan>)>,
) -> Option<(String, String, Option<FileSpan>)> {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "raw_string" || node.kind() == "comment" {
            continue;
        }
        if matches!(node.kind(), "simple_expansion" | "expansion") {
            if let Some(name) = expansion_var_name(node, src)
                && let Some((reason, origin)) = tainted.get(name)
            {
                return Some((name.to_string(), reason.clone(), origin.clone()));
            }
            continue;
        }
        if node.child_count() == 0 && node_text(node, src).contains("__fouine_gha_untrusted_") {
            return Some((
                "github.event".to_string(),
                "inline untrusted GitHub Actions expression".to_string(),
                None,
            ));
        }
        for i in (0..node.child_count()).rev() {
            if let Some(ch) = node.child(i) {
                stack.push(ch);
            }
        }
    }
    None
}

fn collect_arithmetic_assigned_vars(root: Node<'_>, src: &str, out: &mut DetSet<String>) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "binary_expression" => {
                if let Some(op) = node.child_by_field_name("operator") {
                    let op_txt = node_text(op, src);
                    if op_txt.contains('=')
                        && !matches!(op_txt, "==" | "!=" | "<=" | ">=")
                        && let Some(lhs) = node.child_by_field_name("left")
                    {
                        let name = node_text(lhs, src).trim();
                        if is_shell_ident(name) {
                            out.insert(name.to_string());
                        }
                    }
                }
            }
            "postfix_expression" | "unary_expression" | "update_expression" => {
                let txt = node_text(node, src);
                if txt.contains("++") || txt.contains("--") {
                    for i in 0..node.child_count() {
                        if let Some(ch) = node.child(i)
                            && ch.kind() == "variable_name"
                        {
                            let name = node_text(ch, src);
                            if is_shell_ident(name) {
                                out.insert(name.to_string());
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        for i in (0..node.child_count()).rev() {
            if let Some(ch) = node.child(i) {
                stack.push(ch);
            }
        }
    }
}

fn is_exit_or_return_block(root: Node<'_>, src: &str) -> bool {
    // A nested exit in a pipeline, subshell, function or conditional list
    // does not prove that the branch terminates the current shell.
    root.kind() == "command"
        && matches!(command_name_and_args(root, src).0, Some("exit" | "return"))
}

/// Extracts `(var_name, is_non_empty_guard)` from a condition like `[ -n "$x" ]`, `[[ -v x ]]`,
/// `test ! -z "$x"`, or `[ -z "$x" ]`. Returns `true` when the variable is guaranteed set/non-empty
/// in the truthy branch and `false` when it is checked empty/unset (`-z`).
fn extract_condition_var_guard(cond: Node<'_>, src: &str) -> Option<(String, bool)> {
    let mut node = cond;
    let mut negated = false;
    loop {
        if node.kind() == "negated_command" {
            negated = !negated;
            let mut next = None;
            for i in 0..node.child_count() {
                if let Some(ch) = node.child(i)
                    && ch.is_named()
                {
                    next = Some(ch);
                    break;
                }
            }
            node = next?;
            continue;
        }
        break;
    }

    let (op, target_node) = match node.kind() {
        "test_command" => {
            // `[[ -n "$x" ]]`, `[[ ! -z "$x" ]]`, or `[ -n "$x" ]` (tree-sitter-bash parses `[ ... ]` as `test_command`!)
            let mut named = Vec::new();
            for i in 0..node.child_count() {
                if let Some(ch) = node.child(i)
                    && ch.is_named()
                {
                    named.push(ch);
                }
            }
            let mut cur = *named.first()?;
            if cur.kind() == "negated_expression" {
                negated = !negated;
                let mut sub = None;
                for i in 0..cur.child_count() {
                    if let Some(ch) = cur.child(i)
                        && ch.is_named()
                    {
                        sub = Some(ch);
                        break;
                    }
                }
                cur = sub?;
            }
            if cur.kind() != "unary_expression" {
                return None;
            }
            let op_node = cur.child(0)?;
            let op_txt = node_text(op_node, src);
            let val_node = cur
                .child_by_field_name("argument")
                .or_else(|| cur.child(1))?;
            (op_txt, val_node)
        }
        "command" => {
            let (name_opt, args) = command_name_and_args(node, src);
            let base = name_opt?.rsplit('/').next().unwrap_or(name_opt?);
            if !matches!(base, "[" | "test") {
                return None;
            }
            let mut idx = 0usize;
            if args.get(idx).is_some_and(|n| node_text(*n, src) == "!") {
                negated = !negated;
                idx += 1;
            }
            let op_txt = node_text(*args.get(idx)?, src);
            let val_node = *args.get(idx + 1)?;
            (op_txt, val_node)
        }
        _ => return None,
    };

    let base_non_empty = match op {
        "-n" | "-v" => true,
        "-z" => false,
        _ => return None,
    };
    let is_non_empty = if negated {
        !base_non_empty
    } else {
        base_non_empty
    };

    // Extract variable name from `"$x"`, `$x`, `${x}`, or bare `x` (for `-v x`).
    let mut stack = vec![target_node];
    while let Some(cur) = stack.pop() {
        if matches!(cur.kind(), "simple_expansion" | "expansion")
            && let Some(name) = expansion_var_name(cur, src)
        {
            return Some((name.to_string(), is_non_empty));
        }
        if op == "-v" && cur.child_count() == 0 {
            let raw = unquote_shell_token(node_text(cur, src));
            if is_shell_ident(raw) {
                return Some((raw.to_string(), is_non_empty));
            }
        }
        for i in (0..cur.child_count()).rev() {
            if let Some(ch) = cur.child(i) {
                stack.push(ch);
            }
        }
    }
    None
}

fn enclosing_block_end(node: Node<'_>, src_len: usize) -> usize {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if matches!(
            p.kind(),
            "compound_statement"
                | "subshell"
                | "function_definition"
                | "else_clause"
                | "elif_clause"
                | "do_group"
                | "program"
        ) {
            return p.end_byte();
        }
        cur = p.parent();
    }
    src_len
}

fn record_branch_guard(
    guarded_ranges: &mut DetMap<String, Vec<(usize, usize)>>,
    var: String,
    start: usize,
    end: usize,
) {
    if start < end {
        guarded_ranges.entry(var).or_default().push((start, end));
    }
}

fn is_guarded_in_ranges(
    guarded_ranges: &DetMap<String, Vec<(usize, usize)>>,
    var: &str,
    offset: usize,
) -> bool {
    guarded_ranges
        .get(var)
        .is_some_and(|ranges| ranges.iter().any(|&(s, e)| offset >= s && offset < e))
}

fn is_destructive_flag(base: &str, args: &[Node<'_>], src: &str) -> bool {
    for arg in args {
        let tok = unquote_shell_token(node_text(*arg, src));
        if tok == "--" {
            break;
        }
        if tok == "--recursive" {
            return true;
        }
        if tok.starts_with('-') && !tok.starts_with("--") {
            let flags = &tok[1..];
            if base == "rm" && (flags.contains('r') || flags.contains('R')) {
                return true;
            }
            if matches!(base, "chmod" | "chown") && flags.contains('R') {
                return true;
            }
        }
        if base == "chmod" && matches!(tok, "777" | "0777" | "a+rwx") {
            return true;
        }
    }
    false
}

struct IssueEmitter<'a> {
    issues: &'a mut Vec<ResourceNode>,
    seen_keys: DetSet<(String, String, usize)>,
    line_starts: Vec<u32>,
    max_nodes: usize,
    snippet: &'a EmbeddedSnippet,
    host: &'a HostScriptContext,
}

impl<'a> IssueEmitter<'a> {
    fn new(
        issues: &'a mut Vec<ResourceNode>,
        max_nodes: usize,
        snippet: &'a EmbeddedSnippet,
        host: &'a HostScriptContext,
    ) -> Self {
        Self {
            issues,
            seen_keys: DetSet::new(),
            line_starts: build_line_starts(&snippet.virtual_source),
            max_nodes,
            snippet,
            host,
        }
    }

    fn push(
        &mut self,
        issue_kind: &str,
        name: &str,
        vspan: SourceSpan,
        extra_attrs: &[(&str, String)],
        value_origin: Option<FileSpan>,
    ) {
        if self.issues.len() >= self.max_nodes {
            return;
        }
        let host_span = self.snippet.map_span(vspan);
        let line_key = line_number_with_starts(
            &self.line_starts,
            self.snippet.virtual_source.len(),
            vspan.start_byte as usize,
        );
        if !self
            .seen_keys
            .insert((issue_kind.to_string(), name.to_string(), line_key))
        {
            return;
        }
        let mut attrs = DetMap::new();
        attrs.insert("issue".to_string(), issue_kind.to_string());
        if let Some(d) = self.host.dialect {
            attrs.insert("dialect".to_string(), d.as_str().to_string());
        }
        for (k, v) in extra_attrs {
            attrs.insert((*k).to_string(), v.clone());
        }
        let origin = self.host.host_path.as_ref().map(|hp| OriginSpan {
            template_span: FileSpan {
                path: hp.clone(),
                span: host_span,
            },
            value_origin: value_origin.map(Box::new),
            helper_chain: Vec::new(),
        });
        self.issues.push(ResourceNode {
            id: format!(
                "shell:{issue_kind}:{name}:{line_key}:{}",
                host_span.start_byte
            ),
            kind: "ShellIssue".to_string(),
            name: name.to_string(),
            namespace: None,
            deployment_unit: self.host.host_path.as_ref().map(|p| p.as_str().to_string()),
            attributes: attrs,
            attribute_origins: DetMap::new(),
            labels: DetMap::new(),
            edges: Vec::new(),
            origin,
        });
    }
}

fn command_name_and_args<'a>(cmd: Node<'a>, src: &'a str) -> (Option<&'a str>, Vec<Node<'a>>) {
    let mut raw_name = None;
    let mut args = Vec::new();
    let mut c = cmd.walk();
    for ch in cmd.children(&mut c) {
        if ch.kind() == "command_name" && raw_name.is_none() {
            raw_name = Some(node_text(ch, src));
        } else if ch.kind() != "variable_assignment"
            && ch.kind() != "file_redirect"
            && ch.kind() != "heredoc_redirect"
            && ch.kind() != "herestring_redirect"
            && ch.kind() != "comment"
            && ch.is_named()
        {
            args.push(ch);
        }
    }
    // Skip `sudo`/`env`/`command`/`builtin`/`exec` wrapper prefixes.
    let mut idx = 0usize;
    let mut name = raw_name;
    while let Some(w) = name {
        let base = w.rsplit('/').next().unwrap_or(w);
        if matches!(base, "sudo" | "env" | "command" | "builtin" | "exec")
            && let Some(next_arg) = args.get(idx)
        {
            let next_txt = node_text(*next_arg, src);
            if next_txt.contains('=') && !next_txt.starts_with('=') {
                idx += 1;
                continue;
            }
            name = Some(next_txt);
            idx += 1;
            continue;
        }
        break;
    }
    (name, args.into_iter().skip(idx).collect())
}

fn extract_github_env_keys(cmd: Node<'_>, src: &str, out: &mut DetSet<String>) -> bool {
    let (name_opt, args) = command_name_and_args(cmd, src);
    let Some(name) = name_opt else {
        return false;
    };
    let base = name.rsplit('/').next().unwrap_or(name);
    if !matches!(base, "echo" | "printf") || args.is_empty() {
        return false;
    }
    let mut found_literal = false;
    for arg in &args {
        let unq = unquote_shell_token(node_text(*arg, src));
        if let Some((lhs, _)) = unq.split_once('=') {
            let key = lhs.trim();
            if is_shell_ident(key) {
                out.insert(key.to_string());
                found_literal = true;
            }
        } else if let Some((lhs, _)) = unq.split_once("<<") {
            let key = lhs.trim();
            if is_shell_ident(key) {
                out.insert(key.to_string());
                found_literal = true;
            }
        }
    }
    found_literal
}

fn collect_github_env_redirect_exports(
    redir_stmt: Node<'_>,
    src: &str,
    exports: &mut DetSet<String>,
) -> bool {
    let mut writes_github_env = false;
    let mut c = redir_stmt.walk();
    for ch in redir_stmt.children(&mut c) {
        if ch.kind() == "file_redirect" && node_text(ch, src).contains("GITHUB_ENV") {
            writes_github_env = true;
        }
    }
    if !writes_github_env {
        return false;
    }
    if let Some(body) = redir_stmt.child_by_field_name("body") {
        if body.kind() == "command" {
            if extract_github_env_keys(body, src, exports) {
                return false;
            }
            return true;
        }
        return true;
    }
    true
}

fn has_set_flag(args: &[Node<'_>], src: &str, short_flag: char, long_name: &str) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let tok = node_text(args[i], src);
        if tok == "-o"
            && args
                .get(i + 1)
                .is_some_and(|n| node_text(*n, src) == long_name)
        {
            return true;
        }
        if tok.starts_with('-') && !tok.starts_with("--") {
            if tok[1..].contains(short_flag) && short_flag != 'o' {
                return true;
            }
            if tok[1..].contains('o')
                && args
                    .get(i + 1)
                    .is_some_and(|n| node_text(*n, src) == long_name)
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Parses a shell snippet with `tree-sitter-bash` and evaluates cross-layer host context,
/// dialect bashisms, variable definitions/references, and taint propagation (`ADR-022`).
/// Returns `None` only when `tree-sitter-bash` fails to parse the input.
pub fn try_analyze_shell_with_context(
    snippet: &EmbeddedSnippet,
    host: &HostScriptContext,
    max_nodes: usize,
) -> Option<ShellAnalysisReport> {
    let raw = &snippet.virtual_source;
    let mut report = ShellAnalysisReport::default();
    if raw.trim().is_empty() {
        return Some(report);
    }

    let masked: Cow<'_, str> = if raw.contains("${{") {
        let mut buf = String::with_capacity(raw.len());
        mask_gha_expressions_same_len(raw, &mut buf);
        Cow::Owned(buf)
    } else {
        Cow::Borrowed(raw.as_str())
    };

    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .expect("tree-sitter-bash loads");
    let tree = parser.parse(masked.as_ref(), None)?;

    let dialect = host.dialect.or(snippet.dialect);
    let strict_posix = host.explicit_dialect && dialect.is_some_and(ShellDialect::is_strict_posix);
    let mut has_pipefail = host.default_pipefail;
    let mut saw_pipeline = false;
    let mut nounset = false;
    let mut tainted_vars: DetMap<String, (String, Option<FileSpan>)> = host.tainted_env.clone();
    let mut comment_ranges: Vec<(usize, usize)> = Vec::new();
    let mut referenced_vars: Vec<(String, SourceSpan, bool)> = Vec::new();

    // First iterative pre-order pass: collect comments, definitions, and taint propagation.
    let mut stack = vec![tree.root_node()];
    let mut all_commands: Vec<Node<'_>> = Vec::new();
    let mut all_pipelines: Vec<Node<'_>> = Vec::new();
    let mut all_redirects: Vec<Node<'_>> = Vec::new();
    let mut bashism_nodes: Vec<(SourceSpan, &'static str)> = Vec::new();
    let mut guarded_ranges: DetMap<String, Vec<(usize, usize)>> = DetMap::new();
    let mut required_ranges: DetMap<String, Vec<(usize, usize)>> = DetMap::new();

    while let Some(node) = stack.pop() {
        match node.kind() {
            "unset_command" => {
                // Even a conditional unset can invalidate an earlier check.
                for ranges in required_ranges.values_mut() {
                    for (_, end) in ranges {
                        *end = (*end).min(node.start_byte());
                    }
                }
            }
            "command" => {
                let (name, args) = command_name_and_args(node, &masked);
                if name == Some(":")
                    && node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "program")
                    && !node.next_sibling().is_some_and(|next| next.kind() == "&")
                {
                    // A required expansion in a standalone command aborts
                    // the script before later uses when the variable is missing.
                    for arg in args {
                        let text = node_text(arg, &masked);
                        let text = text
                            .strip_prefix('"')
                            .and_then(|s| s.strip_suffix('"'))
                            .unwrap_or(text);
                        if let Some(inner) =
                            text.strip_prefix("${").and_then(|s| s.strip_suffix('}'))
                            && let Some((name, _)) = inner.split_once('?')
                        {
                            let name = name.strip_suffix(':').unwrap_or(name);
                            if is_shell_ident(name)
                                && arg.kind() != "raw_string"
                                && (arg.kind() == "expansion"
                                    || arg.named_child_count() == 1
                                        && arg
                                            .named_child(0)
                                            .is_some_and(|child| child.kind() == "expansion"))
                            {
                                record_branch_guard(
                                    &mut required_ranges,
                                    name.to_string(),
                                    node.end_byte(),
                                    masked.len(),
                                );
                            }
                        }
                    }
                }
                all_commands.push(node);
            }
            "comment" => {
                comment_ranges.push((node.start_byte(), node.end_byte()));
                continue;
            }
            "variable_assignment" => {
                if let Some(name_node) = node.child_by_field_name("name") {
                    let name = node_text(name_node, &masked);
                    if is_shell_ident(name) {
                        report.defined_vars.insert(name.to_string());
                        if let Some(val_node) = node.child_by_field_name("value")
                            && let Some((_, reason, origin)) =
                                find_first_tainted_ref(val_node, &masked, &tainted_vars)
                        {
                            tainted_vars.insert(name.to_string(), (reason, origin));
                        }
                    }
                }
            }
            "declaration_command" => {
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    if ch.kind() == "variable_name" {
                        let name = node_text(ch, &masked);
                        if is_shell_ident(name) {
                            report.defined_vars.insert(name.to_string());
                        }
                    } else if ch.kind() == "variable_assignment"
                        && let Some(n) = ch.child_by_field_name("name")
                    {
                        let name = node_text(n, &masked);
                        if is_shell_ident(name) {
                            report.defined_vars.insert(name.to_string());
                            if let Some(v) = ch.child_by_field_name("value")
                                && let Some((_, reason, origin)) =
                                    find_first_tainted_ref(v, &masked, &tainted_vars)
                            {
                                tainted_vars.insert(name.to_string(), (reason, origin));
                            }
                        }
                    } else if strict_posix
                        && matches!(node_text(ch, &masked), "-a" | "-A" | "declare" | "typeset")
                    {
                        bashism_nodes.push((
                            SourceSpan::new(node.start_byte() as u32, node.end_byte() as u32),
                            "declare/array",
                        ));
                    }
                }
            }
            "for_statement" | "select_statement" => {
                if let Some(var_node) = node.child_by_field_name("variable") {
                    let name = node_text(var_node, &masked);
                    if is_shell_ident(name) {
                        report.defined_vars.insert(name.to_string());
                    }
                }
            }
            "arithmetic_command" | "arithmetic_expansion" | "c_style_consequence" => {
                collect_arithmetic_assigned_vars(node, &masked, &mut report.defined_vars);
            }
            "redirected_statement" => {
                if collect_github_env_redirect_exports(
                    node,
                    &masked,
                    &mut report.github_env_exports,
                ) {
                    report.writes_dynamic_github_env = true;
                }
                for k in &report.github_env_exports {
                    report.defined_vars.insert(k.clone());
                }
            }
            "pipeline" => {
                all_pipelines.push(node);
            }
            "file_redirect" => {
                all_redirects.push(node);
            }
            "if_statement" => {
                if let Some(cond) = node.child_by_field_name("condition")
                    && let Some((var, is_non_empty)) = extract_condition_var_guard(cond, &masked)
                {
                    let mut then_start = None;
                    let mut then_end = node.end_byte();
                    let mut else_node = None;
                    let mut saw_then = false;
                    let mut then_exits = false;
                    for i in 0..node.child_count() {
                        if let Some(ch) = node.child(i) {
                            match ch.kind() {
                                "then" => {
                                    saw_then = true;
                                    then_start = Some(ch.end_byte());
                                }
                                "elif_clause" | "else_clause" if saw_then => {
                                    then_end = then_end.min(ch.start_byte());
                                    if ch.kind() == "else_clause" {
                                        else_node = Some(ch);
                                    }
                                }
                                "fi" if saw_then => {
                                    then_end = then_end.min(ch.start_byte());
                                }
                                _ if saw_then
                                    && then_end == node.end_byte()
                                    && is_exit_or_return_block(ch, &masked) =>
                                {
                                    then_exits = true;
                                }
                                _ => {}
                            }
                        }
                    }
                    if is_non_empty {
                        if let Some(ts) = then_start {
                            record_branch_guard(&mut guarded_ranges, var, ts, then_end);
                        }
                    } else {
                        if let Some(en) = else_node {
                            record_branch_guard(
                                &mut guarded_ranges,
                                var.clone(),
                                en.start_byte(),
                                en.end_byte(),
                            );
                        }
                        if then_exits {
                            let scope_end = enclosing_block_end(node, masked.len());
                            record_branch_guard(
                                &mut guarded_ranges,
                                var,
                                node.end_byte(),
                                scope_end,
                            );
                        }
                    }
                }
            }
            "list" => {
                if let (Some(lhs), Some(op_node), Some(rhs)) = (
                    node.child_by_field_name("left").or_else(|| node.child(0)),
                    node.child_by_field_name("operator")
                        .or_else(|| node.child(1)),
                    node.child_by_field_name("right").or_else(|| node.child(2)),
                ) {
                    let op = node_text(op_node, &masked);
                    if let Some((var, is_non_empty)) = extract_condition_var_guard(lhs, &masked) {
                        if op == "&&" && is_non_empty {
                            record_branch_guard(
                                &mut guarded_ranges,
                                var,
                                rhs.start_byte(),
                                rhs.end_byte(),
                            );
                        } else if op == "||"
                            && is_non_empty
                            && is_exit_or_return_block(rhs, &masked)
                        {
                            let scope_end = enclosing_block_end(node, masked.len());
                            record_branch_guard(
                                &mut guarded_ranges,
                                var,
                                node.end_byte(),
                                scope_end,
                            );
                        }
                    }
                }
            }
            "test_command"
                if strict_posix && node_text(node, &masked).trim_start().starts_with("[[") =>
            {
                bashism_nodes.push((
                    SourceSpan::new(node.start_byte() as u32, node.end_byte() as u32),
                    "[[ ... ]]",
                ));
            }
            "process_substitution" if strict_posix => {
                bashism_nodes.push((
                    SourceSpan::new(node.start_byte() as u32, node.end_byte() as u32),
                    "process substitution",
                ));
            }
            "array" if strict_posix => {
                bashism_nodes.push((
                    SourceSpan::new(node.start_byte() as u32, node.end_byte() as u32),
                    "array literal",
                ));
            }
            "function_definition"
                if strict_posix
                    && node_text(node, &masked)
                        .trim_start()
                        .starts_with("function ") =>
            {
                bashism_nodes.push((
                    SourceSpan::new(node.start_byte() as u32, node.end_byte() as u32),
                    "function keyword",
                ));
            }
            _ => {}
        }
        for i in (0..node.child_count()).rev() {
            if let Some(ch) = node.child(i) {
                stack.push(ch);
            }
        }
    }
    comment_ranges.sort_unstable();

    let mut emitter = IssueEmitter::new(&mut report.issue_nodes, max_nodes, snippet, host);

    // Check raw `${{ github.event.* }}` / `${{ github.head_ref }}` and `${{ env.VAR }}` outside `#` comments.
    for (start, end, expr) in find_untrusted_gha_expressions(raw) {
        if is_inside_comment(start, &comment_ranges) {
            continue;
        }
        report.has_untrusted_gha_expr = true;
        emitter.push(
            "host_tainted_command",
            "github-event-expr",
            SourceSpan::new(start as u32, end as u32),
            &[
                ("variable", expr.clone()),
                (
                    "reason",
                    "Untrusted GitHub Actions expression interpolated directly into script"
                        .to_string(),
                ),
            ],
            None,
        );
    }
    if host.closed_host_env {
        for (start, end, var) in find_gha_env_expressions(raw) {
            if is_inside_comment(start, &comment_ranges) {
                continue;
            }
            if host.defined_env.contains(&var)
                || report.github_env_exports.contains(&var)
                || is_builtin_var(&var)
                || host.allowed_env_prefixes.iter().any(|p| var.starts_with(p))
            {
                continue;
            }
            let (reason, origin) = host
                .out_of_scope_vars
                .get(&var)
                .map(|(r, o)| (r.clone(), o.clone()))
                .unwrap_or_else(|| (format!("Workflow env.{var} is not defined in scope"), None));
            emitter.push(
                "undefined_variable",
                &var.clone(),
                SourceSpan::new(start as u32, end as u32),
                &[("variable", var), ("scope_detail", reason)],
                origin,
            );
        }
    }

    // Second pass over commands (ordered top-to-bottom).
    all_commands.reverse();
    for cmd in all_commands {
        report.command_count += 1;
        let (name_opt, args) = command_name_and_args(cmd, &masked);
        let Some(name_raw) = name_opt else {
            continue;
        };
        let base = name_raw.rsplit('/').next().unwrap_or(name_raw);
        let cmd_vspan = SourceSpan::new(cmd.start_byte() as u32, cmd.end_byte() as u32);

        match base {
            "set" => {
                if has_set_flag(&args, &masked, 'u', "nounset") {
                    nounset = true;
                }
                if has_set_flag(&args, &masked, 'o', "pipefail") {
                    has_pipefail = true;
                    if host.explicit_dialect && dialect == Some(ShellDialect::Dash) {
                        bashism_nodes.push((cmd_vspan, "set -o pipefail"));
                    }
                }
            }
            "source" => {
                report.has_external_source = true;
                if strict_posix {
                    bashism_nodes.push((cmd_vspan, "source"));
                }
            }
            "." => {
                report.has_external_source = true;
            }
            "read" => {
                let mut bound_any = false;
                for arg in &args {
                    let t = node_text(*arg, &masked);
                    if !t.starts_with('-') && is_shell_ident(t) {
                        report.defined_vars.insert(t.to_string());
                        bound_any = true;
                    }
                }
                if !bound_any {
                    report.defined_vars.insert("REPLY".to_string());
                }
            }
            "getopts" => {
                if let Some(var_arg) = args.get(1) {
                    let t = node_text(*var_arg, &masked);
                    if is_shell_ident(t) {
                        report.defined_vars.insert(t.to_string());
                    }
                }
                report.defined_vars.insert("OPTARG".to_string());
                report.defined_vars.insert("OPTIND".to_string());
            }
            "printf" => {
                let mut i = 0usize;
                while i < args.len() {
                    if node_text(args[i], &masked) == "-v"
                        && let Some(next) = args.get(i + 1)
                    {
                        let t = node_text(*next, &masked);
                        if is_shell_ident(t) {
                            report.defined_vars.insert(t.to_string());
                        }
                        i += 2;
                        continue;
                    }
                    i += 1;
                }
            }
            "mapfile" | "readarray" => {
                let mut bound = false;
                for arg in args.iter().rev() {
                    let t = node_text(*arg, &masked);
                    if !t.starts_with('-') && is_shell_ident(t) {
                        report.defined_vars.insert(t.to_string());
                        bound = true;
                        break;
                    }
                }
                if !bound {
                    report.defined_vars.insert("MAPFILE".to_string());
                }
            }
            "eval" => {
                let mut arg_refs = Vec::new();
                let mut tainted_hit = None;
                for arg in &args {
                    collect_referenced_vars(*arg, &masked, &mut arg_refs);
                    if tainted_hit.is_none() {
                        tainted_hit = find_first_tainted_ref(*arg, &masked, &tainted_vars);
                    }
                }
                let has_cmd_sub = args.iter().any(|a| node_text(*a, &masked).contains("$("));
                if !arg_refs.is_empty()
                    || has_cmd_sub
                    || args
                        .iter()
                        .any(|a| node_text(*a, &masked).contains("__fouine_gha_untrusted_"))
                {
                    report.has_unquoted_eval = true;
                    emitter.push(
                        "dynamic_eval",
                        "eval",
                        cmd_vspan,
                        &[("construct", "eval".to_string())],
                        None,
                    );
                }
                if let Some((tvar, reason, origin)) = tainted_hit {
                    emitter.push(
                        "host_tainted_command",
                        &tvar.clone(),
                        cmd_vspan,
                        &[("variable", tvar), ("reason", reason)],
                        origin,
                    );
                }
            }
            s if is_shell_binary(s) => {
                let c_idx = args.iter().position(|a| {
                    let t = node_text(*a, &masked);
                    t == "-c" || (t.starts_with('-') && !t.starts_with("--") && t.contains('c'))
                });
                if let Some(ci) = c_idx
                    && let Some(script_arg) = args.get(ci + 1)
                {
                    let mut arg_refs = Vec::new();
                    collect_referenced_vars(*script_arg, &masked, &mut arg_refs);
                    if !arg_refs.is_empty() {
                        report.has_unquoted_eval = true;
                        emitter.push(
                            "dynamic_eval",
                            s,
                            cmd_vspan,
                            &[("construct", format!("{s} -c"))],
                            None,
                        );
                    }
                    if let Some((tvar, reason, origin)) =
                        find_first_tainted_ref(*script_arg, &masked, &tainted_vars)
                    {
                        emitter.push(
                            "host_tainted_command",
                            &tvar.clone(),
                            cmd_vspan,
                            &[("variable", tvar), ("reason", reason)],
                            origin,
                        );
                    }
                }
            }
            _ => {}
        }

        // Unquoted variable expansion in destructive recursive commands (`rm -rf $VAR`, `chmod -R 777 $VAR`).
        if matches!(base, "rm" | "chmod" | "chown") && is_destructive_flag(base, &args, &masked) {
            let mut after_ddash = false;
            for arg in &args {
                let raw_arg = node_text(*arg, &masked);
                if !after_ddash && raw_arg == "--" {
                    after_ddash = true;
                    continue;
                }
                if !after_ddash && raw_arg.starts_with('-') {
                    continue;
                }
                let mut stack_a = vec![*arg];
                while let Some(cur) = stack_a.pop() {
                    if matches!(cur.kind(), "raw_string" | "string" | "comment") {
                        continue;
                    }
                    if matches!(cur.kind(), "simple_expansion" | "expansion")
                        && !is_quoted_or_double_bracket(cur)
                        && let Some(var) = expansion_var_name(cur, &masked)
                    {
                        emitter.push(
                            "unquoted_destructive_var",
                            base,
                            cmd_vspan,
                            &[
                                ("construct", format!("{base} ${var}")),
                                ("variable", var.to_string()),
                            ],
                            None,
                        );
                        break;
                    }
                    for i in (0..cur.child_count()).rev() {
                        if let Some(ch) = cur.child(i) {
                            stack_a.push(ch);
                        }
                    }
                }
            }
        }

        // For regular commands, double-quoted `"$TAINTED_ENV"` is GitHub's recommended safe pattern;
        // only flag unquoted expansions of `tainted_vars` (word-splitting/glob/flag injection).
        if !matches!(base, "eval") && !tainted_vars.is_empty() {
            for arg in &args {
                let mut stack_a = vec![*arg];
                while let Some(cur) = stack_a.pop() {
                    if cur.kind() == "raw_string"
                        || cur.kind() == "string"
                        || cur.kind() == "comment"
                    {
                        continue;
                    }
                    if matches!(cur.kind(), "simple_expansion" | "expansion")
                        && !is_quoted_or_double_bracket(cur)
                        && let Some(var) = expansion_var_name(cur, &masked)
                        && let Some((reason, origin)) = tainted_vars.get(var)
                    {
                        emitter.push(
                            "host_tainted_command",
                            var,
                            SourceSpan::new(cur.start_byte() as u32, cur.end_byte() as u32),
                            &[
                                ("variable", var.to_string()),
                                ("reason", format!("Unquoted tainted variable: {reason}")),
                            ],
                            origin.clone(),
                        );
                    }
                    let mut c = cur.walk();
                    for ch in cur.children(&mut c) {
                        stack_a.push(ch);
                    }
                }
            }
        }
    }

    // Pipeline checks (`curl | sh`, `pipefail`).
    for pipe in all_pipelines {
        saw_pipeline = true;
        let mut c = pipe.walk();
        let stages: Vec<Node<'_>> = pipe.children(&mut c).filter(|ch| ch.is_named()).collect();
        let mut saw_downloader = false;
        for stage in stages {
            let cmd_node = if stage.kind() == "command" {
                Some(stage)
            } else if stage.kind() == "redirected_statement" {
                stage
                    .child_by_field_name("body")
                    .filter(|b| b.kind() == "command")
            } else {
                None
            };
            if let Some(cn) = cmd_node
                && let (Some(w), _) = command_name_and_args(cn, &masked)
            {
                if is_downloader_binary(w) {
                    saw_downloader = true;
                } else if saw_downloader && is_shell_binary(w) {
                    report.has_curl_pipe_shell = true;
                    emitter.push(
                        "pipe_to_shell",
                        w,
                        SourceSpan::new(pipe.start_byte() as u32, pipe.end_byte() as u32),
                        &[("construct", format!("downloader | {w}"))],
                        None,
                    );
                }
            }
        }
    }
    report.has_pipeline_without_pipefail = saw_pipeline && !has_pipefail;

    // Predictable `/tmp/...` / `/var/tmp/...` output redirections without `mktemp` / expansions.
    for redir in all_redirects {
        let mut is_write = false;
        for i in 0..redir.child_count() {
            if let Some(ch) = redir.child(i) {
                let kind = ch.kind();
                if matches!(kind, ">" | ">>" | ">|" | "&>" | "&>>") {
                    is_write = true;
                    break;
                }
            }
        }
        if !is_write {
            continue;
        }
        let Some(dest_node) = redir.child_by_field_name("destination") else {
            continue;
        };
        let raw_dest = node_text(dest_node, &masked);
        if raw_dest.contains('$') || raw_dest.contains('`') {
            continue;
        }
        let dest = unquote_shell_token(raw_dest);
        if (dest.starts_with("/tmp/") || dest.starts_with("/var/tmp/")) && dest.len() > 5 {
            emitter.push(
                "predictable_tmp_write",
                dest,
                SourceSpan::new(redir.start_byte() as u32, redir.end_byte() as u32),
                &[("path", dest.to_string())],
                None,
            );
        }
    }

    // Emit POSIX bashism issues.
    for (vspan, construct) in bashism_nodes {
        emitter.push(
            "posix_bashism",
            construct,
            vspan,
            &[("construct", construct.to_string())],
            None,
        );
    }

    // Collect referenced variables across the full CST (ignoring single quotes and comments).
    collect_referenced_vars(tree.root_node(), &masked, &mut referenced_vars);
    for (var, vspan, guarded) in referenced_vars {
        if var == "RANDOM" && strict_posix {
            emitter.push(
                "posix_bashism",
                "$RANDOM",
                vspan,
                &[("construct", "$RANDOM".to_string())],
                None,
            );
            continue;
        }
        if guarded
            || is_guarded_in_ranges(&guarded_ranges, &var, vspan.start_byte as usize)
            || is_guarded_in_ranges(&required_ranges, &var, vspan.start_byte as usize)
            || report.has_external_source
            || report.defined_vars.contains(&var)
            || host.defined_env.contains(&var)
            || is_builtin_var(&var)
            || host.allowed_env_prefixes.iter().any(|p| var.starts_with(p))
        {
            continue;
        }
        if let Some((reason, origin)) = host.out_of_scope_vars.get(&var) {
            emitter.push(
                "undefined_variable",
                &var.clone(),
                vspan,
                &[("variable", var), ("scope_detail", reason.clone())],
                origin.clone(),
            );
        } else if host.closed_host_env || nounset || var.bytes().any(|b| b.is_ascii_lowercase()) {
            let reason = if host.closed_host_env {
                "Variable is not defined in script or host environment".to_string()
            } else if nounset {
                "Variable is referenced under `set -u` without assignment".to_string()
            } else {
                "Unassigned local shell variable".to_string()
            };
            emitter.push(
                "undefined_variable",
                &var.clone(),
                vspan,
                &[("variable", var), ("scope_detail", reason)],
                None,
            );
        }
    }

    Some(report)
}

/// Parses a shell snippet with `tree-sitter-bash` and evaluates cross-layer host context,
/// dialect bashisms, variable definitions/references, and taint propagation (`ADR-022`).
pub fn analyze_shell_with_context(
    snippet: &EmbeddedSnippet,
    host: &HostScriptContext,
    max_nodes: usize,
) -> ShellAnalysisReport {
    try_analyze_shell_with_context(snippet, host, max_nodes).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_required_expansions_guard_later_uses() {
        let src = r#"set -u
echo "$BEFORE"
: "${BEFORE:?required}"
echo "$BEFORE"
: ${OTHER?required}
echo "$OTHER"
( : "${SUBSHELL:?required}" )
echo "$SUBSHELL"
if true; then : "${CONDITIONAL:?required}"; fi
echo "$CONDITIONAL"
: "${BACKGROUND:?required}" &
echo "$BACKGROUND"
: '${LITERAL:?required}'
echo "$LITERAL"
unset OTHER
echo "$OTHER"
echo "$UNDEFINED"
"#;
        let snippet = EmbeddedSnippet::identity(LanguageId::Shell, Some(ShellDialect::Bash), src);
        let report = analyze_shell_with_context(&snippet, &HostScriptContext::default(), 64);
        let variables: Vec<_> = report
            .issue_nodes
            .iter()
            .filter(|node| {
                node.attributes.get("issue").map(String::as_str) == Some("undefined_variable")
            })
            .map(|node| node.attributes["variable"].as_str())
            .collect();
        assert_eq!(
            variables,
            [
                "BEFORE",
                "SUBSHELL",
                "CONDITIONAL",
                "BACKGROUND",
                "LITERAL",
                "OTHER",
                "UNDEFINED"
            ]
        );
    }

    #[test]
    fn detects_bashism_undefined_var_taint_and_safe_quoted_env() {
        let src = "#!/bin/dash\n[[ -f /tmp/a ]]\nsource ./other.sh\n";
        let snip = EmbeddedSnippet::identity(LanguageId::Shell, Some(ShellDialect::Dash), src);
        let host = HostScriptContext {
            host_path: Some(RepoPath::new("run.dash").unwrap()),
            dialect: Some(ShellDialect::Dash),
            explicit_dialect: true,
            ..Default::default()
        };
        let rep = analyze_shell_with_context(&snip, &host, 64);
        assert!(rep.has_external_source);
        assert!(
            rep.issue_nodes
                .iter()
                .any(|n| n.attributes.get("issue").map(String::as_str) == Some("posix_bashism"))
        );

        let gha = "echo \"$PR_TITLE\"\neval \"$PR_TITLE\"\n";
        let gha_snip = EmbeddedSnippet::identity(LanguageId::Shell, Some(ShellDialect::Bash), gha);
        let mut tainted = DetMap::new();
        tainted.insert(
            "PR_TITLE".into(),
            ("github.event.pull_request.title".into(), None),
        );
        let gha_host = HostScriptContext {
            host_path: Some(RepoPath::new(".github/workflows/ci.yml").unwrap()),
            dialect: Some(ShellDialect::Bash),
            closed_host_env: true,
            defined_env: DetSet::from(["PR_TITLE".into()]),
            tainted_env: tainted,
            ..Default::default()
        };
        let rep2 = analyze_shell_with_context(&gha_snip, &gha_host, 64);
        let taint_hits: Vec<_> = rep2
            .issue_nodes
            .iter()
            .filter(|n| {
                n.attributes.get("issue").map(String::as_str) == Some("host_tainted_command")
            })
            .collect();
        assert_eq!(
            taint_hits.len(),
            1,
            "only eval should trigger: {taint_hits:?}"
        );
    }
}
