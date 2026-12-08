#![forbid(unsafe_code)]

use std::fmt;

/// Abstract Pillar / View-only CWE IDs explicitly rejected at compile time (`ADR-007 §5`).
const REJECTED_ABSTRACT_PILLAR_OR_VIEW_CWES: &[u32] = &[
    1000, 1008, 1025, 1026, 1035, 1194, 1210, 1305, 1340, 1350, 1400, 699, 700, 703, 707, 710_000,
    284_000, 664, 682, 691, 693, 697,
];

/// Deprecated CWE IDs rejected with migration guidance (`ADR-007 §5`).
const DEPRECATED_CWES: &[(u32, u32)] = &[(249, 22), (533, 532), (534, 532), (719, 327)];

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CweValidationError {
    ZeroOrOutOfRange(u32),
    AbstractPillarOrView(u32),
    Deprecated { id: u32, replacement: u32 },
}

impl fmt::Display for CweValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroOrOutOfRange(id) => {
                write!(f, "CWE-{id} is not a valid positive MITRE CWE identifier")
            }
            Self::AbstractPillarOrView(id) => write!(
                f,
                "CWE-{id} is an abstract Pillar/View ID; map to a concrete Base/Variant/Class CWE"
            ),
            Self::Deprecated { id, replacement } => write!(
                f,
                "CWE-{id} is deprecated in MITRE CWE; use CWE-{replacement} instead"
            ),
        }
    }
}

impl std::error::Error for CweValidationError {}

/// Normalizes strings like `"CWE-089: Improper Neutralization..."`, `"external/cwe/cwe-079"`,
/// or `"89"` to canonical positive unpadded integers (`ADR-007 §5.3`, `ADR-012 §2`).
pub fn normalize_cwe_string(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("NVD-CWE-noinfo")
        || trimmed.eq_ignore_ascii_case("NVD-CWE-Other")
    {
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();
    let digits_start = if let Some(pos) = lower.find("cwe-") {
        &trimmed[pos + 4..]
    } else {
        trimmed
    };

    let digits: String = digits_start
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u32>().ok().filter(|&n| n > 0)
}

/// Validates that a CWE integer is a concrete MITRE Base/Variant/Class CWE (`ADR-007 §5`).
pub fn validate_cwe_id(id: u32) -> Result<(), CweValidationError> {
    if id == 0 || id > 9999 {
        return Err(CweValidationError::ZeroOrOutOfRange(id));
    }
    if REJECTED_ABSTRACT_PILLAR_OR_VIEW_CWES.contains(&id) {
        return Err(CweValidationError::AbstractPillarOrView(id));
    }
    if let Some(&(_, replacement)) = DEPRECATED_CWES.iter().find(|&&(dep, _)| dep == id) {
        return Err(CweValidationError::Deprecated { id, replacement });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_opengrep_and_codeql_cwe_formats() {
        assert_eq!(
            normalize_cwe_string("CWE-089: Improper Neutralization of SQL"),
            Some(89)
        );
        assert_eq!(normalize_cwe_string("external/cwe/cwe-079"), Some(79));
        assert_eq!(normalize_cwe_string("250"), Some(250));
        assert_eq!(normalize_cwe_string("NVD-CWE-noinfo"), None);
    }

    #[test]
    fn rejects_pillar_view_and_deprecated_cwes() {
        assert!(validate_cwe_id(89).is_ok());
        assert!(validate_cwe_id(250).is_ok());
        assert!(matches!(
            validate_cwe_id(1000),
            Err(CweValidationError::AbstractPillarOrView(1000))
        ));
        assert!(matches!(
            validate_cwe_id(699),
            Err(CweValidationError::AbstractPillarOrView(699))
        ));
        assert!(matches!(
            validate_cwe_id(719),
            Err(CweValidationError::Deprecated {
                id: 719,
                replacement: 327
            })
        ));
    }
}
