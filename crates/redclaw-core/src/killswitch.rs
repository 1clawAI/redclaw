//! Global kill switch. Every engine loop checks it and aborts promptly when
//! tripped. Cloneable and cheap; a trip is visible to all holders at once.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::Notify;

/// A cheap, cloneable abort flag shared across the engine.
#[derive(Clone, Default)]
pub struct KillSwitch {
    tripped: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl KillSwitch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Trip the switch. Idempotent; wakes every task awaiting [`KillSwitch::cancelled`].
    pub fn trip(&self) {
        self.tripped.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    /// Whether the switch has been tripped.
    pub fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }

    /// Resolve as soon as the switch is (or becomes) tripped.
    pub async fn cancelled(&self) {
        loop {
            if self.is_tripped() {
                return;
            }
            // Register for notification, then re-check to avoid a lost wakeup.
            let fut = self.notify.notified();
            if self.is_tripped() {
                return;
            }
            fut.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trip_is_visible() {
        let ks = KillSwitch::new();
        assert!(!ks.is_tripped());
        ks.trip();
        assert!(ks.is_tripped());
    }

    #[tokio::test]
    async fn cancelled_resolves_after_trip() {
        let ks = KillSwitch::new();
        let ks2 = ks.clone();
        let waiter = tokio::spawn(async move { ks2.cancelled().await });
        // Not yet tripped: the waiter should still be pending shortly.
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert!(!waiter.is_finished());
        ks.trip();
        tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
            .await
            .expect("cancelled resolved")
            .expect("task ok");
    }

    #[tokio::test]
    async fn cancelled_returns_immediately_if_already_tripped() {
        let ks = KillSwitch::new();
        ks.trip();
        tokio::time::timeout(std::time::Duration::from_secs(1), ks.cancelled())
            .await
            .expect("immediate");
    }
}
