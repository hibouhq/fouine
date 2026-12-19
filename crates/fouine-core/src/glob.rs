#![forbid(unsafe_code)]

//! Pure, linear-time deterministic glob matching shared across Fouine crates
//! and mirrored in Hibou's presence verification (`ADR-010`).

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Token {
    /// `**/` — matches zero or more complete path segments at start or after `/`.
    StarStarSlash,
    /// `**` — matches zero or more of any character, including `/`.
    StarStar,
    /// `*` — matches zero or more non-`/` characters.
    Star,
    /// `?` — matches any single non-`/` character.
    Question,
    /// Exact literal character.
    Char(char),
}

fn normalize_slashes(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s
}

fn tokenize(pattern: &str) -> Vec<Token> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '*' && i + 1 < chars.len() && chars[i + 1] == '*' {
            if i + 2 < chars.len() && chars[i + 2] == '/' {
                tokens.push(Token::StarStarSlash);
                i += 3;
            } else {
                tokens.push(Token::StarStar);
                i += 2;
            }
        } else if chars[i] == '*' {
            tokens.push(Token::Star);
            i += 1;
        } else if chars[i] == '?' {
            tokens.push(Token::Question);
            i += 1;
        } else {
            tokens.push(Token::Char(chars[i]));
            i += 1;
        }
    }
    tokens
}

fn epsilon_close(state: &mut [bool], tokens: &[Token], at_slash_or_start: bool) {
    for (t, tok) in tokens.iter().enumerate() {
        if !state[t] {
            continue;
        }
        match tok {
            Token::Star | Token::StarStar => state[t + 1] = true,
            Token::StarStarSlash if at_slash_or_start => state[t + 1] = true,
            _ => {}
        }
    }
}

fn run_nfa(tokens: &[Token], text: &str) -> Vec<bool> {
    let mut state = vec![false; tokens.len() + 1];
    state[0] = true;
    epsilon_close(&mut state, tokens, true);

    for ch in text.chars() {
        let mut next = vec![false; tokens.len() + 1];
        for (t, tok) in tokens.iter().enumerate() {
            if !state[t] {
                continue;
            }
            match *tok {
                Token::StarStar => {
                    next[t] = true;
                }
                Token::StarStarSlash => {
                    next[t] = true;
                    if ch == '/' {
                        next[t + 1] = true;
                    }
                }
                Token::Star => {
                    if ch != '/' {
                        next[t] = true;
                    }
                }
                Token::Question => {
                    if ch != '/' {
                        next[t + 1] = true;
                    }
                }
                Token::Char(c) => {
                    if ch == c {
                        next[t + 1] = true;
                    }
                }
            }
        }
        epsilon_close(&mut next, tokens, ch == '/');
        state = next;
    }
    state
}

fn matches_tokens(tokens: &[Token], text: &str) -> bool {
    run_nfa(tokens, text)[tokens.len()]
}

fn any_ancestor_matches(tokens: &[Token], dir: &str) -> bool {
    if matches_tokens(tokens, dir) {
        return true;
    }
    for (idx, ch) in dir.char_indices() {
        if ch == '/' && matches_tokens(tokens, &dir[..idx]) {
            return true;
        }
    }
    false
}

/// Pure, linear-time glob matcher supporting `**/`, `**`, `*`, and `?` over forward-slash repo paths.
pub fn glob_matches(pattern: &str, path: &str) -> bool {
    let norm_pat = normalize_slashes(pattern);
    if norm_pat.is_empty() {
        return false;
    }
    let norm_path = normalize_slashes(path);
    let tokens = tokenize(&norm_pat);
    matches_tokens(&tokens, &norm_path)
}

/// Conservatively reports whether an exclusion glob could affect any file under `dir`.
pub fn glob_may_affect_dir(pattern: &str, dir: &str) -> bool {
    let norm_pat = normalize_slashes(pattern);
    let norm_pat = norm_pat.trim_end_matches('/');
    if norm_pat.is_empty() {
        return false;
    }
    let norm_dir = normalize_slashes(dir);
    let norm_dir = norm_dir.trim_end_matches('/');
    if norm_dir.is_empty() || norm_dir == "." {
        return true;
    }
    let tokens = tokenize(norm_pat);
    if any_ancestor_matches(&tokens, norm_dir) {
        return true;
    }
    let probe = format!("{norm_dir}/");
    let state = run_nfa(&tokens, &probe);
    state[..tokens.len()].iter().any(|&active| active)
}

fn has_matching_ext(path: &str, extensions: &[&str]) -> bool {
    let fname = path.rsplit('/').next().unwrap_or(path);
    let Some((_, ext)) = fname.rsplit_once('.') else {
        return false;
    };
    extensions.iter().any(|e| e.eq_ignore_ascii_case(ext))
}

fn tail_extension_compatible(tokens: &[Token], extensions: &[&str]) -> bool {
    let last_wild = tokens.iter().rposition(|t| !matches!(t, Token::Char(_)));
    let start = last_wild.map_or(0, |i| i + 1);
    let tail: String = tokens[start..]
        .iter()
        .filter_map(|t| match *t {
            Token::Char(c) => Some(c),
            _ => None,
        })
        .collect();
    let fname = tail.rsplit('/').next().unwrap_or(&tail);
    let Some((_, ext_suffix)) = fname.rsplit_once('.') else {
        return true;
    };
    let ext_suffix_lower = ext_suffix.to_ascii_lowercase();
    extensions
        .iter()
        .any(|e| e.to_ascii_lowercase().ends_with(&ext_suffix_lower))
}

/// Reports whether an exclusion path or glob could hide a file with one of `extensions`
/// inside `dir` (and optionally its subdirectories).
pub fn glob_may_match_extensions_in_dir(
    pattern: &str,
    dir: &str,
    include_subdirs: bool,
    extensions: &[&str],
) -> bool {
    let norm_pat = normalize_slashes(pattern);
    let norm_pat = norm_pat.trim_end_matches('/');
    if norm_pat.is_empty() {
        return false;
    }
    let norm_dir = normalize_slashes(dir);
    let norm_dir = norm_dir.trim_end_matches('/');
    let norm_dir = if norm_dir == "." { "" } else { norm_dir };

    if !norm_pat.contains('*') && !norm_pat.contains('?') {
        if !has_matching_ext(norm_pat, extensions) {
            return false;
        }
        if include_subdirs {
            return norm_dir.is_empty()
                || norm_pat == norm_dir
                || norm_pat
                    .strip_prefix(norm_dir)
                    .is_some_and(|rest| rest.starts_with('/'));
        }
        let parent = norm_pat.rsplit_once('/').map_or("", |(p, _)| p);
        return parent == norm_dir;
    }

    let tokens = tokenize(norm_pat);
    if !tail_extension_compatible(&tokens, extensions) {
        return false;
    }

    if norm_dir.is_empty() {
        if include_subdirs {
            return true;
        }
        return !tokens.contains(&Token::Char('/'));
    }

    if any_ancestor_matches(&tokens, norm_dir) {
        return true;
    }
    let probe = format!("{norm_dir}/");
    let state = run_nfa(&tokens, &probe);
    if include_subdirs {
        return state[..tokens.len()].iter().any(|&active| active);
    }
    state[..tokens.len()]
        .iter()
        .enumerate()
        .any(|(t, &active)| active && !tokens[t..].contains(&Token::Char('/')))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matches_respects_star_star_slash_boundaries() {
        assert!(glob_matches("**/testdata/**", "testdata/x.go"));
        assert!(glob_matches("**/testdata/**", "a/b/testdata/x.go"));
        assert!(!glob_matches("**/testdata/**", "mytestdata/x.go"));
        assert!(glob_matches("a/**/b.go", "a/b.go"));
        assert!(glob_matches("a/**/b.go", "a/x/y/b.go"));
        assert!(!glob_matches("a/**/b.go", "a/cb.go"));
        assert!(glob_matches("**/foo.go", "foo.go"));
        assert!(glob_matches("**/foo.go", "sub/foo.go"));
        assert!(!glob_matches("**/foo.go", "barfoo.go"));
        assert!(glob_matches("foo**/b.go", "foo/b.go"));
        assert!(glob_matches("foo**/b.go", "foobar/b.go"));
        assert!(glob_matches("src/legacy/**", "src/legacy/sub/Cache.java"));
        assert!(!glob_matches("src/legacy/**", "src/main/App.java"));
        assert!(!glob_matches("*.yaml", "k8s/pod.yaml"));
        assert!(glob_matches("*.yaml", "pod.yaml"));
        assert!(!glob_matches("", "pod.yaml"));
    }

    #[test]
    fn glob_may_affect_dir_and_yaml_scoping() {
        assert!(glob_may_affect_dir("vendor/**", "vendor"));
        assert!(glob_may_affect_dir("vendor/**", "vendor/pkg"));
        assert!(!glob_may_affect_dir("vendor/**", "k8s"));
        assert!(!glob_may_affect_dir("k8s_other/**", "k8s"));
        assert!(glob_may_affect_dir("k8s/sub/**", "k8s"));
        assert!(!glob_may_affect_dir("*.yaml", "k8s"));
        assert!(glob_may_affect_dir("**/policy.yaml", "k8s"));
        assert!(glob_may_affect_dir("services/**", "services/k8s"));
        assert!(glob_may_affect_dir("services", "services/k8s"));

        const K8S: &[&str] = &["yaml", "yml"];
        const HELM: &[&str] = &["yaml", "yml", "tpl"];
        const KUSTOMIZE: &[&str] = &["yaml", "yml", "json"];

        assert!(!glob_may_match_extensions_in_dir(".env", "", false, K8S));
        assert!(!glob_may_match_extensions_in_dir("a.sh", "k8s", false, K8S));
        assert!(!glob_may_match_extensions_in_dir(
            "main.tf", "k8s", false, K8S
        ));
        assert!(!glob_may_match_extensions_in_dir(
            "Dockerfile",
            "k8s",
            false,
            K8S
        ));
        assert!(!glob_may_match_extensions_in_dir(
            "other.go", "k8s", false, K8S
        ));
        assert!(!glob_may_match_extensions_in_dir(
            "vendor/**",
            "k8s",
            false,
            K8S
        ));
        assert!(!glob_may_match_extensions_in_dir(
            "vendor/**",
            "",
            false,
            K8S
        ));
        assert!(glob_may_match_extensions_in_dir(
            "vendor/**",
            "",
            true,
            HELM
        ));
        assert!(glob_may_match_extensions_in_dir(
            "k8s/policy.yaml",
            "k8s",
            false,
            K8S
        ));
        assert!(glob_may_match_extensions_in_dir(
            "k8s/policy.YAML",
            "k8s",
            false,
            K8S
        ));
        assert!(!glob_may_match_extensions_in_dir(
            "k8s/policy.yaml",
            "k8s_other",
            false,
            K8S
        ));
        assert!(!glob_may_match_extensions_in_dir(
            "k8s/sub/**",
            "k8s",
            false,
            K8S
        ));
        assert!(glob_may_match_extensions_in_dir(
            "k8s/sub/**",
            "k8s",
            true,
            HELM
        ));
        assert!(!glob_may_match_extensions_in_dir(
            "**/*.go", "k8s", false, K8S
        ));
        assert!(glob_may_match_extensions_in_dir(
            "**/*.yaml",
            "k8s",
            false,
            K8S
        ));
        assert!(!glob_may_match_extensions_in_dir(
            "**/*.tpl", "k8s", false, K8S
        ));
        assert!(glob_may_match_extensions_in_dir(
            "**/*.tpl", "chart", true, HELM
        ));
        assert!(!glob_may_match_extensions_in_dir(
            "**/*.json",
            "k8s",
            false,
            K8S
        ));
        assert!(glob_may_match_extensions_in_dir(
            "**/*.json",
            "",
            true,
            KUSTOMIZE
        ));
    }
}
