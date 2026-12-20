//! Loss recovery for live coded approvals. A request names only a subject.
//! The authenticated channel chooses the column index. A report reply is
//! always our own original signature, with no new scoring or journal work.

use super::{Bytes, GET_COLUMN, GET_REPORT, Id, Participant, VALIDATORS};
use crate::mac::RETRY;
use std::collections::VecDeque;
use tokio::time::Instant;

// Two possible subjects per block across the optimistic pipeline, including
// the current view and handoff. Only locally produced data can enter these
// caches. Keep the two rings separate on rotating leaders.
const RETAIN: usize = 2 * (16 + 2);

struct Saved<T> {
    id: Id,
    value: T,
    sent: [Option<Instant>; VALIDATORS],
}

struct Ring<T>(VecDeque<Saved<T>>);

impl<T> Default for Ring<T> {
    fn default() -> Self {
        Self(VecDeque::new())
    }
}

impl<T> Ring<T> {
    fn save(&mut self, id: Id, value: T) {
        if self.0.iter().any(|entry| entry.id == id) {
            return;
        }
        if self.0.len() >= RETAIN {
            self.0.pop_front();
        }
        self.0.push_back(Saved {
            id,
            value,
            sent: [None; VALIDATORS],
        });
    }

    fn get(&mut self, id: &Id, peer: usize, now: Instant) -> Option<&T> {
        let entry = self.0.iter_mut().rev().find(|e| e.id == *id)?;
        let last = entry.sent.get_mut(peer)?;
        if last.is_some_and(|at| now.saturating_duration_since(at) < RETRY / 2) {
            return None;
        }
        *last = Some(now);
        Some(&entry.value)
    }
}

#[derive(Default)]
pub(super) struct Cache {
    columns: Ring<Vec<Bytes>>,
    reports: Ring<Bytes>,
}

impl Cache {
    pub(super) fn columns(&mut self, id: Id, columns: Vec<Bytes>) {
        debug_assert_eq!(columns.len(), VALIDATORS);
        self.columns.save(id, columns);
    }

    pub(super) fn report(&mut self, id: Id, report: Bytes) {
        self.reports.save(id, report);
    }

    pub(super) fn reply(
        &mut self,
        peer: Participant,
        kind: u8,
        id: &Id,
        now: Instant,
    ) -> Option<Bytes> {
        let peer = usize::from(peer);
        match kind {
            GET_COLUMN => self.columns.get(id, peer, now)?.get(peer).cloned(),
            GET_REPORT => self.reports.get(id, peer, now).cloned(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repairs_are_exact_peer_private_and_rate_limited() {
        let mut cache = Cache::default();
        let id = [1; 32];
        let now = Instant::now();
        let columns = (0..VALIDATORS)
            .map(|i| Bytes::from(vec![i as u8]))
            .collect::<Vec<_>>();
        cache.columns(id, columns.clone());
        let vote = Bytes::from_static(b"original signed report");
        cache.report(id, vote.clone());
        cache.report(id, Bytes::from_static(b"replacement"));
        for (i, expected) in columns.iter().enumerate() {
            let peer = Participant::from_usize(i);
            assert_eq!(
                cache.reply(peer, GET_COLUMN, &id, now).as_ref(),
                Some(expected)
            );
            assert!(cache.reply(peer, GET_COLUMN, &id, now).is_none());
            assert_eq!(
                cache.reply(peer, GET_REPORT, &id, now).as_ref(),
                Some(&vote)
            );
            assert!(cache.reply(peer, GET_REPORT, &id, now).is_none());
            assert_eq!(
                cache
                    .reply(peer, GET_REPORT, &id, now + crate::mac::RETRY)
                    .as_ref(),
                Some(&vote)
            );
            assert!(cache.reply(peer, GET_COLUMN, &[2; 32], now).is_none());
        }
        for i in 0..RETAIN {
            cache.report([2 + i as u8; 32], vote.clone());
        }
        assert_eq!(cache.reports.0.len(), RETAIN);
        assert!(
            cache
                .reply(
                    Participant::new(0),
                    GET_REPORT,
                    &id,
                    now + 2 * crate::mac::RETRY
                )
                .is_none()
        );
        assert_eq!(cache.columns.0.len(), 1);
    }
}
