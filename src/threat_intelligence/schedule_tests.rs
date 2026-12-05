// SPDX-License-Identifier: MIT OR Apache-2.0
use super::{ScheduledTasks, feed_period};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[test]
fn period_uses_the_override_then_the_global_interval() {
    assert_eq!(feed_period(Some(1800), 3600), Duration::from_secs(1800));
    assert_eq!(feed_period(None, 7200), Duration::from_secs(7200));
}

#[test]
fn period_is_bounded() {
    assert_eq!(feed_period(Some(0), 3600), Duration::from_secs(60));
    assert_eq!(feed_period(None, 0), Duration::from_secs(60));
    assert_eq!(
        feed_period(Some(u64::MAX), 3600),
        Duration::from_secs(365 * 24 * 3600)
    );
}

fn counting(tasks: &mut ScheduledTasks, period: Duration) -> Arc<AtomicUsize> {
    let runs = Arc::new(AtomicUsize::new(0));
    let seen = runs.clone();
    tasks.every(period, move || {
        let seen = seen.clone();
        async move {
            seen.fetch_add(1, Ordering::SeqCst);
        }
    });
    runs
}

#[tokio::test]
async fn job_repeats_but_does_not_run_at_once() {
    let mut tasks = ScheduledTasks::default();
    let slow = counting(&mut tasks, Duration::from_secs(3600));
    let fast = counting(&mut tasks, Duration::from_millis(10));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(fast.load(Ordering::SeqCst) >= 2);
    assert_eq!(slow.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn dropping_the_tasks_stops_the_job() {
    let mut tasks = ScheduledTasks::default();
    let runs = counting(&mut tasks, Duration::from_millis(10));
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(tasks);
    tokio::time::sleep(Duration::from_millis(30)).await;
    let after_drop = runs.load(Ordering::SeqCst);
    assert!(after_drop >= 1);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(runs.load(Ordering::SeqCst), after_drop);
}
