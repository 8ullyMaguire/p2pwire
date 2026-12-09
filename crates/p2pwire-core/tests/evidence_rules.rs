//! The evidence model's rules: which tiers must cite, which must not, and what a rendered line
//! says. These are the rules every protocol crate in the workspace is documented against, so they
//! are the ones that must not drift silently.

use p2pwire_core::evidence::{Artifact, ClaimError};
use p2pwire_core::{Claim, Evidence, Tier};

/// Every tier, so a rule about "all tiers" is checked against all of them rather than the three a
/// fixture happened to mention.
const TIERS: [Tier; 4] = [
    Tier::Measured,
    Tier::Derived,
    Tier::Unverified,
    Tier::Retracted,
];

#[test]
fn measured_derived_and_retracted_are_obliged_to_cite() {
    // "a claim tagged Measured or Derived must name at least one artifact" — and a retracted claim
    // keeps what disproved it, so it cites too.
    assert!(Tier::Measured.requires_evidence());
    assert!(Tier::Derived.requires_evidence());
    assert!(Tier::Retracted.requires_evidence());
    assert!(!Tier::Unverified.requires_evidence());
}

#[test]
fn each_tier_asks_for_a_different_amount_of_proof() {
    // A derived claim is not a measured one: it follows from other claims by construction and has
    // no observation of its own, so the obligation is the same while the tier is not.
    for tier in [Tier::Measured, Tier::Derived, Tier::Retracted] {
        let missing = Claim::new("p.x", "t", tier).validate();
        assert_eq!(
            missing,
            Err(ClaimError::MissingEvidence {
                id: "p.x".into(),
                tier
            }),
            "{tier} must report its own tier"
        );
        assert!(
            Claim::new("p.x", "t", tier)
                .with(Evidence::probe("gate"))
                .validate()
                .is_ok(),
            "{tier} with an artifact"
        );
    }
    // And UNVERIFIED is the one tier that may say nothing at all.
    assert!(Claim::new("p.x", "t", Tier::Unverified).validate().is_ok());
}

#[test]
fn an_unverified_claim_may_not_carry_proof() {
    // Tagged UNVERIFIED and carrying an artifact is a contradiction, and the count is part of the
    // report: two artifacts must say two.
    let one = Claim::new("p.x", "hunch", Tier::Unverified).with(Evidence::capture("c1"));
    assert_eq!(
        one.validate(),
        Err(ClaimError::EvidenceOnUnverified {
            id: "p.x".into(),
            count: 1
        })
    );
    let two = Claim::new("p.x", "hunch", Tier::Unverified)
        .with(Evidence::capture("c1"))
        .with(Evidence::spec("bep-3"));
    assert_eq!(
        two.validate(),
        Err(ClaimError::EvidenceOnUnverified {
            id: "p.x".into(),
            count: 2
        })
    );
}

#[test]
fn a_rendered_line_names_the_tier_the_id_and_the_artifacts() {
    let c = Claim::new("p.nonce", "datagram[0:4] is cleartext", Tier::Measured)
        .with(Evidence::capture("repro-1: 216 of 425"))
        .with(Evidence::probe("cargo test -p p2pwire-p"));
    assert_eq!(
        c.render(),
        "- **MEASURED** p.nonce — datagram[0:4] is cleartext \
         [capture:repro-1: 216 of 425; probe:cargo test -p p2pwire-p]"
    );
}

#[test]
fn a_claim_with_no_artifact_renders_without_a_bracket() {
    let c = Claim::new("p.x", "unproven", Tier::Unverified);
    assert_eq!(c.render(), "- **UNVERIFIED** p.x — unproven");
    assert!(!c.render().contains('['));
}

#[test]
fn every_artifact_kind_has_its_own_label() {
    // The labels are what a reader greps for; two kinds sharing one would be a silent merge.
    for (artifact, label) in [
        (Artifact::Capture, "capture"),
        (Artifact::Probe, "probe"),
        (Artifact::Disassembly, "asm"),
        (Artifact::Comparison, "compare"),
        (Artifact::Spec, "spec"),
        (Artifact::Inference, "inference"),
    ] {
        assert_eq!(artifact.as_str(), label);
        assert_eq!(Evidence::new(artifact, "r").artifact, artifact);
    }
}

#[test]
fn every_tier_has_its_own_name() {
    for (tier, name) in [
        (Tier::Measured, "MEASURED"),
        (Tier::Derived, "DERIVED"),
        (Tier::Unverified, "UNVERIFIED"),
        (Tier::Retracted, "RETRACTED"),
    ] {
        assert_eq!(tier.as_str(), name);
        assert_eq!(tier.to_string(), name);
    }
}

#[test]
fn the_tiers_are_ordered_from_most_to_least_known() {
    // `Tier` derives `Ord` so a consumer can sort a report; the order is ascending by how much is
    // known, which is the order of the declaration and must not drift.
    assert!(Tier::Measured < Tier::Derived);
    assert!(Tier::Derived < Tier::Unverified);
    assert!(Tier::Unverified < Tier::Retracted);
    let mut sorted = TIERS.to_vec();
    sorted.sort();
    assert_eq!(sorted, TIERS, "already in ascending order");
}

#[test]
fn the_constructors_tag_the_artifact_they_are_named_for() {
    assert_eq!(Evidence::capture("r").artifact, Artifact::Capture);
    assert_eq!(Evidence::probe("r").artifact, Artifact::Probe);
    assert_eq!(Evidence::asm("r").artifact, Artifact::Disassembly);
    assert_eq!(Evidence::comparison("r").artifact, Artifact::Comparison);
    assert_eq!(Evidence::spec("r").artifact, Artifact::Spec);
    assert_eq!(Evidence::inference("r").artifact, Artifact::Inference);
}
