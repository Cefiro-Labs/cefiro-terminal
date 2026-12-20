//! In-memory baselines for detecting edits in the profile and gateway forms.
//! Do not retain another plaintext copy of passwords, keys or imported files.
use sha2::{Digest, Sha256};

#[derive(Default, PartialEq, Eq)]
pub struct Baseline([u8; 32]);

#[derive(Default)]
pub struct Draft(Sha256);

impl Draft {
    /// Include the length so editing two adjacent fields cannot cancel out.
    pub fn field(&mut self, value: &str) {
        self.0.update(value.len().to_le_bytes());
        self.0.update(value.as_bytes());
    }

    pub fn finish(self) -> Baseline {
        Baseline(self.0.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn distinguishes_field_boundaries_and_same_length_replacements() {
        let baseline = |values: &[&str]| {
            let mut draft = Draft::default();
            for v in values {
                draft.field(v);
            }
            draft.finish()
        };
        assert!(baseline(&["a|b", "c"]) != baseline(&["a", "b|c"]));
        assert!(baseline(&["cert_a"]) != baseline(&["cert_b"]));
        assert!(baseline(&["", "x"]) != baseline(&["x"]));
        assert!(baseline(&["a", "b"]) == baseline(&["a", "b"]));
    }
}
