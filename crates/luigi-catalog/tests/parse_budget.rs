#![cfg_attr(debug_assertions, allow(missing_docs))]
#![cfg(not(debug_assertions))]
//! Roadmap exit criterion: the whole catalog parses in under 50 ms.
//!
//! The file is empty in debug and coverage builds. Reading the files is done once
//! up front, so the timing covers parsing of sources that are already in memory.
//! The minimum of five runs is used to reduce noise (ADR-0050).

use std::{
    path::Path,
    time::{Duration, Instant},
};

use luigi_catalog::catalog_loader::{parse_plan_sources, read_plan_sources};

const BUDGET: Duration = Duration::from_millis(50);
const RUNS: usize = 5;

#[test]
fn parse_plan_sources_whole_catalog_stays_within_the_budget() {
    // Arrange
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/attacks");
    let sources = read_plan_sources(&root).unwrap();

    // Act
    let fastest = (0..RUNS)
        .map(|_| {
            let started = Instant::now();
            let catalog = parse_plan_sources(&sources).unwrap();
            let elapsed = started.elapsed();
            assert_eq!(catalog.len(), 458);
            elapsed
        })
        .min()
        .unwrap();

    // Assert
    assert!(
        fastest < BUDGET,
        "the fastest of {RUNS} runs took {} ms, the budget is {} ms",
        fastest.as_secs_f64() * 1000.0,
        BUDGET.as_millis()
    );
}
