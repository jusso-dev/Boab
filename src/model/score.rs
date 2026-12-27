use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RiskScore {
    pub algorithm_vulnerability: u8,
    pub data_sensitivity: u8,
    pub harvest_now_decrypt_later: u8,
    pub system_criticality: u8,
    pub migration_difficulty: u8,
    #[serde(serialize_with = "as_shortest_decimal")]
    pub priority: f32,
    pub triage_tier: u8,
    pub recommended_action: String,
}

/// The shortest decimal for a 32-bit score. Widened to 64 bits as it is, 6.8
/// prints as 6.800000190734863, which a script comparing priorities would miss.
pub fn shortest_decimal(priority: f32) -> f64 {
    priority
        .to_string()
        .parse()
        .unwrap_or_else(|_| f64::from(priority))
}

fn as_shortest_decimal<S: serde::Serializer>(priority: &f32, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_f64(shortest_decimal(*priority))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priorities_print_as_scored_in_text_and_values() {
        let score = RiskScore {
            algorithm_vulnerability: 8,
            data_sensitivity: 4,
            harvest_now_decrypt_later: 7,
            system_criticality: 6,
            migration_difficulty: 5,
            priority: 6.8,
            triage_tier: 2,
            recommended_action: String::new(),
        };
        let text = serde_json::to_string(&score).unwrap();
        assert!(text.contains("\"priority\":6.8,"), "{text}");
        assert_eq!(serde_json::to_value(&score).unwrap()["priority"], 6.8);
        assert_eq!(serde_json::json!(shortest_decimal(3.0)).to_string(), "3.0");
    }
}
