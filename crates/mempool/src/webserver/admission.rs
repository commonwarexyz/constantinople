//! Admission of request bodies before they are buffered.
//!
//! Handlers buffer whole request bodies, so open connections alone do not
//! bound memory. [`admit_body`] reserves a share of a [`BodyBudget`] for
//! each `POST` body before it is read and answers `503 Service Unavailable`
//! when the budget is exhausted. Handlers release the reservation once they no
//! longer hold the body.

use axum::{
    extract::{Request, State},
    http::{Method, StatusCode, header::CONTENT_LENGTH},
    middleware::Next,
    response::{IntoResponse as _, Response},
};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Bytes per budget unit.
const UNIT_BYTES: usize = 1024;

/// Default bytes of request bodies held at once.
pub const DEFAULT_BODY_BUDGET_BYTES: usize = 256 * 1024 * 1024;

/// Full-size bodies the default budget always admits at once.
const MIN_FULL_BODIES: usize = 4;

/// A budget for the request bodies a server holds at once.
#[derive(Clone)]
pub struct BodyBudget {
    units: Arc<Semaphore>,
    max_request_bytes: usize,
}

impl BodyBudget {
    /// Admits `budget_bytes` of bodies of at most `max_request_bytes` each.
    ///
    /// # Panics
    ///
    /// Panics if the budget cannot hold one body of `max_request_bytes`.
    pub fn new(budget_bytes: usize, max_request_bytes: usize) -> Self {
        let budget_units = units(budget_bytes);
        assert!(
            budget_units >= units(max_request_bytes),
            "body budget must hold one maximum-size request"
        );
        Self {
            units: Arc::new(Semaphore::new(budget_units)),
            max_request_bytes,
        }
    }

    /// The default budget for bodies of at most `max_request_bytes`: the
    /// larger of [`DEFAULT_BODY_BUDGET_BYTES`] and four maximum-size bodies.
    pub fn for_max_request(max_request_bytes: usize) -> Self {
        let budget =
            DEFAULT_BODY_BUDGET_BYTES.max(max_request_bytes.saturating_mul(MIN_FULL_BODIES));
        Self::new(budget, max_request_bytes)
    }

    /// Reserves room for a body that declares `content_length`, or for a
    /// maximum-size body when it declares none or more than the maximum,
    /// without waiting.
    pub fn try_reserve(&self, content_length: Option<usize>) -> Option<BodyPermit> {
        let bytes = content_length
            .filter(|length| *length <= self.max_request_bytes)
            .unwrap_or(self.max_request_bytes);
        let units = u32::try_from(units(bytes)).ok()?;
        self.units
            .clone()
            .try_acquire_many_owned(units)
            .ok()
            .map(|permit| BodyPermit(Arc::new(permit)))
    }
}

/// Rounds `bytes` up to whole budget units, at least one.
fn units(bytes: usize) -> usize {
    bytes.div_ceil(UNIT_BYTES).max(1)
}

/// A body's reservation, released when every clone is dropped.
#[derive(Clone)]
pub struct BodyPermit(
    #[expect(dead_code, reason = "held only to release the reservation on drop")]
    Arc<OwnedSemaphorePermit>,
);

/// Reserves budget for each `POST` body before the handler reads it, and
/// passes the reservation to the handler as an extension.
///
/// Answers `503 Service Unavailable` without reading the body when the
/// budget is exhausted. Other methods pass through.
pub async fn admit_body(
    State(budget): State<BodyBudget>,
    mut request: Request,
    next: Next,
) -> Response {
    if request.method() != Method::POST {
        return next.run(request).await;
    }
    let content_length = request
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    let Some(permit) = budget.try_reserve(content_length) else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    request.extensions_mut().insert(permit);
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::{BodyBudget, UNIT_BYTES};

    #[test]
    fn reservations_follow_declared_lengths() {
        let budget = BodyBudget::new(4 * UNIT_BYTES, 2 * UNIT_BYTES);
        let small = budget.try_reserve(Some(1)).expect("one unit");
        let declared = budget.try_reserve(Some(UNIT_BYTES + 1)).expect("two units");
        assert!(budget.try_reserve(Some(UNIT_BYTES + 1)).is_none());
        let last = budget.try_reserve(Some(UNIT_BYTES)).expect("last unit");
        assert!(budget.try_reserve(Some(0)).is_none());
        drop((small, declared, last));

        // Undeclared and oversized bodies reserve the maximum request size.
        let undeclared = budget.try_reserve(None).expect("maximum");
        let oversized = budget.try_reserve(Some(usize::MAX)).expect("maximum");
        assert!(budget.try_reserve(Some(1)).is_none());
        drop(undeclared);

        // A reservation lasts until its last clone drops.
        let clone = oversized.clone();
        drop(oversized);
        let refill = budget.try_reserve(None).expect("freed maximum");
        assert!(budget.try_reserve(Some(1)).is_none());
        drop(clone);
        assert!(budget.try_reserve(None).is_some());
        drop(refill);
    }

    #[test]
    #[should_panic(expected = "body budget must hold one maximum-size request")]
    fn budget_must_hold_one_maximum_request() {
        BodyBudget::new(UNIT_BYTES, 2 * UNIT_BYTES);
    }

    #[test]
    fn default_budget_holds_four_maximum_requests() {
        let max = 100 * 1024 * 1024;
        let budget = BodyBudget::for_max_request(max);
        let permits: Vec<_> = (0..4)
            .map(|_| budget.try_reserve(None).expect("full body"))
            .collect();
        assert!(budget.try_reserve(Some(1)).is_none());
        drop(permits);
    }
}
