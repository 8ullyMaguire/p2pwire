//! The evidence model: a claim about a foreign protocol carries its proof.
//!
//! Every per-protocol crate in this workspace documents itself in these terms.
//! The rule that makes it more than a comment is [`Claim::validate`]: a claim
//! tagged [`Tier::Measured`] or [`Tier::Derived`] **must** name at least one
//! artifact, and a claim tagged [`Tier::Unverified`] must not pretend to.
//!
//! ```
//! use p2pwire_core::{Claim, Evidence, Tier};
//!
//! let c = Claim::new("fopnu.kdf.fold", "key = SHA3-256(in)[0:16] ^ SHA3-256(in)[16:32]",
//!                    Tier::Measured)
//!     .with(Evidence::probe("2,673 of 2,673 fully captured KDF inputs reproduce"));
//! assert!(c.validate().is_ok());
//!
//! let bad = Claim::new("fopnu.guess", "the nonce is a counter", Tier::Measured);
//! assert!(bad.validate().is_err(), "a measured claim with no artifact must be rejected");
//! ```

use std::fmt;

/// How much is actually known about a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    /// Observed directly: a live exchange, a hook, a decompilation read off the
    /// instructions, or a side-by-side launch of the real implementation.
    Measured,
    /// Follows from measured facts by construction, with no independent
    /// observation of its own. A byte layout implied by a verified codec is
    /// derived, not measured.
    Derived,
    /// Believed and written down so it is visible, but nothing proves it.
    Unverified,
    /// Was claimed, then disproved. Kept so the same ground is not walked twice.
    Retracted,
}

impl Tier {
    /// Whether a claim at this tier is obliged to cite an artifact.
    pub fn requires_evidence(self) -> bool {
        matches!(self, Tier::Measured | Tier::Derived | Tier::Retracted)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Measured => "MEASURED",
            Tier::Derived => "DERIVED",
            Tier::Unverified => "UNVERIFIED",
            Tier::Retracted => "RETRACTED",
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a piece of evidence came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Artifact {
    /// A capture of live traffic (pcap or a hook's JSONL), named by its own id.
    Capture,
    /// A probe or gate that can be re-run and fails when the claim breaks.
    Probe,
    /// A decompilation or disassembly read, named by address.
    Disassembly,
    /// A side-by-side run of the real implementation and ours.
    Comparison,
    /// A published specification or someone else's document.
    Spec,
    /// Reasoning over other claims, with no artifact of its own.
    Inference,
}

impl Artifact {
    pub fn as_str(self) -> &'static str {
        match self {
            Artifact::Capture => "capture",
            Artifact::Probe => "probe",
            Artifact::Disassembly => "asm",
            Artifact::Comparison => "compare",
            Artifact::Spec => "spec",
            Artifact::Inference => "inference",
        }
    }
}

/// One pointer to something a reader could check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub artifact: Artifact,
    /// Free-form locator: a capture id, an address, a command, a URL.
    pub reference: String,
}

impl Evidence {
    pub fn new(artifact: Artifact, reference: impl Into<String>) -> Self {
        Evidence { artifact, reference: reference.into() }
    }
    pub fn capture(reference: impl Into<String>) -> Self {
        Evidence::new(Artifact::Capture, reference)
    }
    pub fn probe(reference: impl Into<String>) -> Self {
        Evidence::new(Artifact::Probe, reference)
    }
    pub fn asm(reference: impl Into<String>) -> Self {
        Evidence::new(Artifact::Disassembly, reference)
    }
    pub fn comparison(reference: impl Into<String>) -> Self {
        Evidence::new(Artifact::Comparison, reference)
    }
    pub fn spec(reference: impl Into<String>) -> Self {
        Evidence::new(Artifact::Spec, reference)
    }
    pub fn inference(reference: impl Into<String>) -> Self {
        Evidence::new(Artifact::Inference, reference)
    }
}

/// Why a claim was rejected by [`Claim::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimError {
    /// Tagged as needing proof, and carries none.
    MissingEvidence { id: String, tier: Tier },
    /// Tagged UNVERIFIED and carries proof anyway, which is a contradiction.
    EvidenceOnUnverified { id: String, count: usize },
}

impl fmt::Display for ClaimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClaimError::MissingEvidence { id, tier } => {
                write!(f, "claim `{id}` is {tier} but names no artifact")
            }
            ClaimError::EvidenceOnUnverified { id, count } => {
                write!(f, "claim `{id}` is UNVERIFIED but names {count} artifact(s)")
            }
        }
    }
}

impl std::error::Error for ClaimError {}

/// A statement about a protocol, with its tier and the artifacts behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// Stable id, namespaced by protocol: `fopnu.kdf.fold`.
    pub id: String,
    pub text: String,
    pub tier: Tier,
    pub evidence: Vec<Evidence>,
}

impl Claim {
    pub fn new(id: impl Into<String>, text: impl Into<String>, tier: Tier) -> Self {
        Claim { id: id.into(), text: text.into(), tier, evidence: Vec::new() }
    }

    #[must_use]
    pub fn with(mut self, e: Evidence) -> Self {
        self.evidence.push(e);
        self
    }

    /// The rule this crate exists for.
    pub fn validate(&self) -> Result<(), ClaimError> {
        match self.tier {
            Tier::Unverified if !self.evidence.is_empty() => {
                Err(ClaimError::EvidenceOnUnverified {
                    id: self.id.clone(),
                    count: self.evidence.len(),
                })
            }
            t if t.requires_evidence() && self.evidence.is_empty() => {
                Err(ClaimError::MissingEvidence { id: self.id.clone(), tier: t })
            }
            _ => Ok(()),
        }
    }

    /// One line, the shape the protocol docs use.
    pub fn render(&self) -> String {
        let refs: Vec<String> = self
            .evidence
            .iter()
            .map(|e| format!("{}:{}", e.artifact.as_str(), e.reference))
            .collect();
        let tail = if refs.is_empty() { String::new() } else { format!(" [{}]", refs.join("; ")) };
        format!("- **{}** {} — {}{}", self.tier, self.id, self.text, tail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measured_claim_needs_an_artifact() {
        let c = Claim::new("x.y", "something", Tier::Measured);
        assert_eq!(
            c.validate(),
            Err(ClaimError::MissingEvidence { id: "x.y".into(), tier: Tier::Measured })
        );
    }

    #[test]
    fn measured_claim_with_an_artifact_passes() {
        let c = Claim::new("x.y", "something", Tier::Measured).with(Evidence::probe("gate x"));
        assert!(c.validate().is_ok());
    }

    #[test]
    fn unverified_claim_must_not_carry_proof() {
        let c = Claim::new("x.y", "hunch", Tier::Unverified).with(Evidence::capture("c1"));
        assert!(matches!(c.validate(), Err(ClaimError::EvidenceOnUnverified { .. })));
        assert!(Claim::new("x.y", "hunch", Tier::Unverified).validate().is_ok());
    }

    #[test]
    fn retracted_claims_keep_what_disproved_them() {
        let c = Claim::new("fopnu.piece.volume", "over-fetch proves the frames are not the file",
                           Tier::Retracted)
            .with(Evidence::capture("14,185 indices for a 15.2 MB frame total"));
        assert!(c.validate().is_ok());
        assert!(Claim::new("fopnu.piece.volume", "x", Tier::Retracted).validate().is_err());
    }

    #[test]
    fn render_carries_the_tier_first() {
        let c = Claim::new("fopnu.nonce", "datagram[0:4] is cleartext", Tier::Measured)
            .with(Evidence::capture("repro-1: 216 of 425"));
        assert!(c.render().starts_with("- **MEASURED** fopnu.nonce"));
        assert!(c.render().contains("capture:repro-1"));
    }
}
