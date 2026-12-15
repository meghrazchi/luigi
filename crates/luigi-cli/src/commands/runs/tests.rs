//! Tests of `luigi runs` on the in-memory stats repository. The PostgreSQL path is in
//! `tests/stats/main.rs`.

use std::num::NonZeroU32;

use luigi_core::primitives::ids::RunId;

use super::*;
use crate::{
    arguments::{DisplayArguments, ModeFilter, StatusFilter},
    test_events::{FIRST_RUN, FailingCall, SECOND_RUN, stored_runs},
    test_facts::{berlin, run_id},
    test_harness::{assert_fails_at_every_offset, block_on, luigi_without_database},
};

fn arguments(limit: u32, mode: Option<ModeFilter>, status: Option<StatusFilter>) -> RunsArguments {
    RunsArguments {
        limit: NonZeroU32::new(limit).unwrap(),
        mode,
        status,
        display: DisplayArguments {
            format: OutputFormat::Table,
            time_zone: berlin(),
        },
    }
}

fn listings() -> Vec<RunListing> {
    block_on(read_runs(&stored_runs(), &arguments(20, None, None))).unwrap()
}

fn rendered(listings: &[RunListing], format: OutputFormat) -> String {
    let mut out = Vec::new();
    render_runs(listings, &berlin(), format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn read_runs_when_filtered_returns_the_matching_runs_newest_first() {
    // Arrange
    let repository = stored_runs();

    // Act
    let all = block_on(read_runs(&repository, &arguments(20, None, None))).unwrap();
    let live = block_on(read_runs(
        &repository,
        &arguments(20, Some(ModeFilter::Live), None),
    ))
    .unwrap();
    let completed = block_on(read_runs(
        &repository,
        &arguments(1, Some(ModeFilter::Sandbox), Some(StatusFilter::Completed)),
    ))
    .unwrap();

    // Assert
    let ids: Vec<RunId> = all.iter().map(|listing| listing.run_id).collect();
    assert_eq!(ids, [run_id(SECOND_RUN), run_id(FIRST_RUN)]);
    assert_eq!(live, Vec::new());
    assert_eq!(completed.len(), 1);
}

#[test]
fn read_runs_when_the_limit_is_too_high_or_the_read_fails_returns_the_error() {
    // Act
    let too_many = block_on(read_runs(&stored_runs(), &arguments(1001, None, None)));
    let failed = block_on(read_runs(&FailingCall::new(1), &arguments(20, None, None)));
    let worked = block_on(read_runs(&FailingCall::new(2), &arguments(20, None, None)));

    // Assert
    assert!(
        too_many
            .unwrap_err()
            .to_string()
            .contains("above the maximum of 1000")
    );
    assert!(failed.unwrap_err().to_string().contains("unavailable"));
    assert_eq!(worked.unwrap().len(), 2);
}

#[test]
fn render_runs_when_runs_are_stored_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&listings(), OutputFormat::Table));
}

#[test]
fn render_runs_when_runs_are_stored_as_json_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&listings(), OutputFormat::Json));
}

#[test]
fn render_runs_when_nothing_is_stored_says_how_to_start() {
    // Act
    let table = rendered(&[], OutputFormat::Table);

    // Assert
    assert!(table.starts_with("No runs are stored yet. Start one with `luigi demo`"));
}

#[test]
fn render_runs_when_the_output_breaks_anywhere_returns_an_error() {
    // Arrange
    let listings = listings();

    // Act and assert
    for format in [OutputFormat::Table, OutputFormat::Json] {
        assert_fails_at_every_offset(|out| render_runs(&listings, &berlin(), format, out));
    }
}

#[test]
fn run_runs_when_no_database_is_configured_explains_how_to_set_one() {
    // Act
    let (code, out, err) = luigi_without_database(&["runs"]);

    // Assert
    assert_eq!(code, 1);
    assert_eq!(out, "");
    assert!(
        err.starts_with("error: no database is configured; set LUIGI_DATABASE_URL"),
        "{err}"
    );
}
