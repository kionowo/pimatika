//! The seam where drift becomes containment.
//!
//! The drift accumulator notices that a destination's traffic has left its
//! baseline, and says so: an `ASYNC_DRIFT_DETECTED` record and a `JAQ_PROPOSAL`
//! (L1 or L2). Noticing is not stopping. A [`Containment`] is what the enforcer
//! asks, on every request a contract already allowed, whether that destination
//! — or the whole workload — has been contained since.
//!
//! The engine ships the question and no answer: with no containment installed,
//! nothing is ever contained. The rules that decide when a proposal is grave
//! enough to quarantine a destination or cut a workload off are a policy, and
//! PimaTika Critical ships one.
//!
//! Whatever a containment decides is recorded by the enforcer, in the same
//! evidence chain as the decisions it changes: a `ContainmentEvent` returned by
//! [`Containment::observe`] is written as its own record, and a request it
//! refuses is an `EGRESS_DENIED` with reason `CONTAINED`.

use crate::drift::JaqProposal;

/// What a containment did about a proposal, for the evidence chain.
///
/// `event_type` is the record's type (for instance `CONTAINMENT_QUARANTINE`);
/// `detail` is a JSON document the policy owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainmentEvent {
    pub event_type: String,
    pub detail: String,
}

/// A containment policy, consulted by [`crate::Enforcer`].
///
/// Both methods are called on the request path and must not block: keep any
/// state behind a short lock, and send alerts elsewhere.
pub trait Containment: Send + Sync {
    /// Called with every drift proposal the enforcer emits for `workload`.
    /// Returns the event to seal when the policy acts on it.
    fn observe(&self, workload: &str, proposal: &JaqProposal) -> Option<ContainmentEvent>;

    /// Whether a request from `workload` to the destination `target_key`
    /// (`target::canonical_key` of the contract's target — the key drift
    /// proposals carry) is contained right now. `Some(detail)` refuses it with
    /// `CONTAINED`, and `detail` becomes the decision's detail.
    fn refusal(&self, workload: &str, target_key: &str) -> Option<String>;
}
