use super::*;

#[test]
fn api_live_when_disabled_allows_nothing_and_hides_keys_in_debug() {
    // Act
    let live = ApiLive::disabled();

    // Assert
    assert!(!live.allows_live());
    assert!(
        format!("{live:?}").starts_with("ApiLive { allow_live: false, evidence_keys: 0"),
        "{live:?}"
    );
    assert_eq!(Timing::default().poll_interval, DEFAULT_POLL_INTERVAL);
    assert_eq!(Timing::default().keep_alive, DEFAULT_KEEP_ALIVE);
}
