use luigi_app::progress::ResumeCounts;
use rmcp::model::NumberOrString;
use ulid::Ulid;

use super::*;

fn run_id() -> RunId {
    RunId::from_ulid(Ulid::from_parts(1, 1))
}

fn observer() -> (McpObserver, mpsc::Receiver<ProgressNotificationParam>) {
    let (sender, updates) = mpsc::channel(PROGRESS_BUFFER);
    let observer = McpObserver {
        progress: Some((ProgressToken(NumberOrString::Number(7)), sender)),
        run_id: None,
        last_finished: None,
    };
    (observer, updates)
}

fn counts(scheduled: u64, in_flight: u64, finished: u64) -> ProgressCounts {
    ProgressCounts {
        scheduled,
        in_flight,
        finished,
    }
}

#[test]
fn mcp_observer_when_attempts_finish_sends_growing_progress_after_the_announcement() {
    // Arrange
    let (mut observer, mut updates) = observer();
    let announcement = RunAnnouncement::Resumed {
        run_id: run_id(),
        counts: ResumeCounts::default(),
    };

    // Act
    observer.progress_changed(counts(4, 1, 0), 10);
    observer.run_announced(&announcement);
    observer.progress_changed(counts(4, 2, 1), 20);
    observer.progress_changed(counts(4, 1, 1), 30);
    observer.progress_changed(counts(4, 0, 4), 40);
    observer.session_ended();
    observer.progress_changed(counts(4, 0, 5), 50);

    // Assert
    assert_eq!(observer.progress_interval(), PROGRESS_INTERVAL);
    let first = updates.try_recv().unwrap();
    assert_eq!((first.progress, first.total), (1.0, Some(4.0)));
    assert_eq!(
        first.message.as_deref(),
        Some(
            format!(
                "run {}: 1 of 4 scheduled attempts finished, 2 in flight",
                run_id()
            )
            .as_str()
        )
    );
    assert_eq!(updates.try_recv().unwrap().progress, 4.0);
    assert!(updates.try_recv().is_err());
}

#[test]
fn progress_number_when_a_count_is_above_u32_shows_the_largest_u32() {
    assert_eq!(progress_number(3), 3.0);
    assert_eq!(progress_number(u64::MAX), f64::from(u32::MAX));
}
