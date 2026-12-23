//! Pimatika core library — in-process governance enforcement for AI agents.
//!
//! Source-available under BSL 1.1 (converts to Apache-2.0 on the Change Date;
//! see LICENSE). Premium drift heuristics (PimaTika Critical) and the managed permit
//! signing service are proprietary and not part of this crate.

// NOTE: PimaTika Critical (proprietary) extends this surface with CriticalJaqLevel (L3/L4),
// PRO_DEFAULT_BASELINE, and industry permit templates. It depends on this crate.
pub mod bundle;
pub mod canon;
pub mod containment;
pub mod drift;
pub mod enforcer;
pub mod evidence_writer;
pub mod permit;
pub mod target;
pub mod timestamp;
pub mod types;
pub mod workload;

pub use bundle::{create_bundle, verify_bundle, BundleManifest, BundleReport, BundleTrust};
pub use containment::{Containment, ContainmentEvent};
pub use drift::{DriftAccumulator, DriftBaseline, DriftSignal, JaqLevel};
pub use enforcer::{
    overlay_canonical_for_signing, sign_overlay, Enforcer, EvidenceWriter, NoopEvidenceWriter,
};
pub use evidence_writer::LitatoliEvidenceWriter;
/// The evidence engine this crate is built against. A crate extending this one
/// uses these types — the signing key, the chain verifier — through this
/// re-export, so the two always agree on which build of it they mean.
pub use litatoli_core;
pub use permit::WorkloadPermit;
pub use types::{DecisionReason, EgressDecision, EgressRequest, PimatikaError, ResolvedTarget};
