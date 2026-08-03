use cvss::v3::Base;
use std::str::FromStr;

/// Parses a CVSS v3.1 vector string and calculates the base score.
pub fn calculate_base_score(vector_str: &str) -> Option<f64> {
    if vector_str.trim().is_empty() {
        return None;
    }

    // Try to parse the vector. If it's valid, return the calculated score.
    match Base::from_str(vector_str) {
        Ok(cvss_base) => Some(cvss_base.score().value()),
        Err(_) => None, // Silently ignore invalid vectors (handled by linter/validator later)
    }
}
