//! CVSS v3.1 base scores, so a finding's severity comes from a vector a
//! reviewer can check, not from the model's say-so.

/// A parsed base vector and its score.
#[derive(Debug, Clone, PartialEq)]
pub struct Scored {
    /// The vector as given, normalised (`CVSS:3.1/AV:N/…`).
    pub vector: String,
    pub score: f64,
    /// `info` (0.0), `low`, `medium`, `high` or `critical`.
    pub severity: &'static str,
}

/// Parse and score a CVSS 3.0 or 3.1 base vector. Every base metric must be
/// there, once; temporal and environmental metrics are allowed and ignored.
pub fn score(vector: &str) -> Result<Scored, String> {
    let v = vector.trim();
    let rest = v
        .strip_prefix("CVSS:3.1/")
        .or_else(|| v.strip_prefix("CVSS:3.0/"))
        .ok_or("a CVSS vector starts with CVSS:3.1/ (e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)")?;
    let mut m = std::collections::BTreeMap::new();
    for part in rest.split('/') {
        let (k, val) = part.split_once(':').ok_or_else(|| format!("`{part}` isn't METRIC:VALUE"))?;
        if m.insert(k, val).is_some() {
            return Err(format!("{k} is given twice"));
        }
    }
    let get = |k: &str| m.get(k).copied().ok_or_else(|| format!("the vector has no {k}"));
    let bad = |k: &str, val: &str| format!("{k}:{val} isn't a CVSS 3.1 value");
    let scope_changed = match get("S")? {
        "U" => false,
        "C" => true,
        x => return Err(bad("S", x)),
    };
    let av = match get("AV")? { "N" => 0.85, "A" => 0.62, "L" => 0.55, "P" => 0.2, x => return Err(bad("AV", x)) };
    let ac = match get("AC")? { "L" => 0.77, "H" => 0.44, x => return Err(bad("AC", x)) };
    let pr = match (get("PR")?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        (x, _) => return Err(bad("PR", x)),
    };
    let ui = match get("UI")? { "N" => 0.85, "R" => 0.62, x => return Err(bad("UI", x)) };
    let cia = |k: &str| -> Result<f64, String> {
        match get(k)? { "H" => Ok(0.56), "L" => Ok(0.22), "N" => Ok(0.0), x => Err(bad(k, x)) }
    };
    let (c, i, a) = (cia("C")?, cia("I")?, cia("A")?);
    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    let impact = if scope_changed { 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15) } else { 6.42 * iss };
    let exploitability = 8.22 * av * ac * pr * ui;
    let score = if impact <= 0.0 {
        0.0
    } else if scope_changed {
        roundup((1.08 * (impact + exploitability)).min(10.0))
    } else {
        roundup((impact + exploitability).min(10.0))
    };
    let order = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"];
    let vector = format!("CVSS:3.1/{}", order.iter().map(|k| format!("{k}:{}", m[k])).collect::<Vec<_>>().join("/"));
    Ok(Scored { vector, score, severity: severity(score) })
}

/// The specification's Roundup: the smallest one-decimal number ≥ x, without
/// floating-point surprises (CVSS 3.1, Appendix A).
fn roundup(x: f64) -> f64 {
    let int = (x * 100_000.0).round() as i64;
    if int % 10_000 == 0 { int as f64 / 100_000.0 } else { ((int / 10_000) + 1) as f64 / 10.0 }
}

pub fn severity(score: f64) -> &'static str {
    match score {
        s if s <= 0.0 => "info",
        s if s < 4.0 => "low",
        s if s < 7.0 => "medium",
        s if s < 9.0 => "high",
        _ => "critical",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scores published by FIRST's calculator.
    #[test]
    fn known_vectors_score_as_published() {
        for (v, want, sev) in [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5, "medium"),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "high"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1, "low"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "info"),
            ("CVSS:3.0/AV:N/AC:L/PR:H/UI:N/S:C/C:L/I:L/A:N/E:P", 5.5, "medium"),
        ] {
            let s = score(v).unwrap();
            assert_eq!((s.score, s.severity), (want, sev), "{v}");
        }
    }

    #[test]
    fn a_broken_vector_says_what_is_wrong() {
        assert!(score("AV:N/AC:L").unwrap_err().contains("CVSS:3.1/"));
        assert!(score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H").unwrap_err().contains("no A"));
        assert!(score("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").unwrap_err().contains("AV:X"));
        assert!(score("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").unwrap_err().contains("twice"));
    }
}
