//! `tools/list` against the reference table and the use case roles (ADR-0060 b).

use std::{collections::BTreeMap, fs, path::Path, sync::Arc};

use luigi_mcp::{authorization::Caller, server::ServerState, tools::Tool};
use luigi_test_support::fakes::stats_repository::InMemoryStatsRepository;

use crate::{FakeStores, connect, environment, real_sources};

/// One row of the tool table: role, read-only and CLI equivalent.
type Row = (String, bool, String);

/// The rows of the tool table in `docs/reference/mcp.md`, by tool name.
fn reference_rows() -> BTreeMap<String, Row> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/mcp.md");
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            let [_, name, role, read_only, cli, _] = cells.as_slice() else {
                return None;
            };
            let name = name.strip_prefix('`')?.strip_suffix('`')?;
            Tool::from_name(name)?;
            Some((
                name.to_owned(),
                (
                    role.trim_matches('`').to_owned(),
                    *read_only == "yes",
                    cli.trim_matches('`').to_owned(),
                ),
            ))
        })
        .collect()
}

#[tokio::test]
async fn tools_list_when_listed_matches_the_reference_table_and_the_use_case_roles() {
    // Arrange
    let state = Arc::new(ServerState::new(
        FakeStores::holding(InMemoryStatsRepository::new()),
        real_sources(),
        environment(None),
    ));
    let client = connect(state, Caller::local_user()).await;
    let rows = reference_rows();

    // Act
    let tools = client.list_all_tools().await.unwrap();

    // Assert
    let names: Vec<&str> = tools.iter().map(|tool| tool.name.as_ref()).collect();
    let expected: Vec<&str> = Tool::ALL.iter().map(|tool| tool.name()).collect();
    assert_eq!(names, expected);
    assert_eq!(rows.len(), tools.len(), "one table row per tool");
    for listed in &tools {
        let tool = Tool::from_name(&listed.name).unwrap();
        let (role, read_only, cli) = &rows[listed.name.as_ref()];
        assert_eq!(role, tool.required_role().slug(), "{}", listed.name);
        assert_eq!(*read_only, tool.is_read_only(), "{}", listed.name);
        assert_eq!(cli, tool.cli_equivalent(), "{}", listed.name);
        let annotations = listed.annotations.as_ref().unwrap();
        assert_eq!(annotations.read_only_hint, Some(tool.is_read_only()));
        assert_eq!(annotations.open_world_hint, Some(tool.is_open_world()));
        assert_eq!(listed.input_schema["type"], "object");
        let properties = listed.input_schema.get("properties");
        assert!(
            properties.is_none_or(|fields| fields.get("live").is_none()),
            "{} has a live input",
            listed.name
        );
    }
    let info = client.peer_info().unwrap();
    assert!(
        info.instructions
            .as_deref()
            .unwrap()
            .contains("untrusted_target_content")
    );
    client.cancel().await.unwrap();
}
