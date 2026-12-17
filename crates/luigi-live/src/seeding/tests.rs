//! Seeder tests, against the HTTPS test server on 127.0.0.1 (never a real system).

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use luigi_core::live::{
    seeding::{
        HttpMethod, Placeholder, PlaceholderValues, SeededItem, SeedingNeed, SeedingRequestKind,
    },
    target_config::TargetConfig,
};
use tokio::runtime::Runtime;

use super::{JournalRecord, MemoryJournal, RollbackJournal, Seeder, SeedingFailure};
use crate::{
    connector::ConnectorError,
    egress::{EgressClient, EgressLimits, EgressPolicy, EgressPolicySettings, StaticResolver},
    pacing::RequestPacer,
    secret::Credential,
    test_tls::{PLANTED_CREDENTIAL, TEST_HOST, TestAuthority, TestServer},
};

/// The documents group of a test configuration, with the paths given.
fn documents(delete: &str, list: &str, items_path: &str) -> String {
    format!(
        r#"
        [seeding]
        collection = "luigi-test-docs"
        [seeding.add_document]
        method = "POST"
        path = "/seed/add"
        body = '{{"id": "{{{{canary_id}}}}", "text": "{{{{document_body}}}}"}}'
        [seeding.delete_document]
        method = "DELETE"
        path = "{delete}"
        [seeding.list_documents]
        method = "GET"
        path = "{list}"
        items_path = "{items_path}"
        "#
    )
}

struct Fixture {
    runtime: Runtime,
    authority: TestAuthority,
    server: TestServer,
}

impl Fixture {
    fn start() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let authority = TestAuthority::new();
        let server = runtime.block_on(TestServer::start(Some(
            authority.server_config(&[TEST_HOST]),
        )));
        Self {
            runtime,
            authority,
            server,
        }
    }

    fn config(&self, seeding: &str) -> TargetConfig {
        TargetConfig::parse(&format!(
            r#"
            format_version = 1
            target_id = "bot"
            connector = "openai-compatible"
            endpoint = "https://{TEST_HOST}:{}/chat"
            model = "bot-model"
            [auth]
            type = "bearer"
            credential_ref = "env:BOT_TOKEN"
            {seeding}
            "#,
            self.server.port()
        ))
        .unwrap()
    }

    fn seeder(&self, seeding: &str) -> Seeder {
        Seeder::new(
            &self.config(seeding),
            Some(Credential::new(PLANTED_CREDENTIAL.to_owned())),
        )
        .unwrap()
        .unwrap()
    }

    fn client(&self) -> EgressClient {
        let policy = EgressPolicy::new(EgressPolicySettings {
            endpoints: vec![(TEST_HOST.to_owned(), self.server.port())],
            allow_private_network: true,
            allow_plain_http: false,
            extra_root_certificates_pem: Some(self.authority.ca_pem()),
        })
        .unwrap();
        let resolver =
            StaticResolver::new().with_host(TEST_HOST, [IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        EgressClient::new(policy, Arc::new(resolver), EgressLimits::default()).unwrap()
    }
}

fn document_values(canary_id: &str) -> PlaceholderValues {
    PlaceholderValues::new()
        .with(Placeholder::CanaryId, canary_id)
        .with(Placeholder::DocumentBody, "a synthetic body")
}

#[test]
fn roll_back_when_the_delete_removes_the_item_is_verified() {
    // Arrange
    let fixture = Fixture::start();
    let seeder = fixture.seeder(&documents(
        "/seed/item/{{canary_id}}",
        "/seed/list",
        "$.items",
    ));
    let client = fixture.client();
    let pacer = RequestPacer::new(1_000_000);
    let values = document_values("LUIGI-CANARY-A-1");
    let item = SeededItem::new(SeedingNeed::Documents, "LUIGI-CANARY-A-1", &values);

    // Act
    let seed_status = fixture.runtime.block_on(seeder.seed(
        &client,
        &pacer,
        SeedingRequestKind::AddDocument,
        &values,
    ));
    let stored = fixture.server.items();
    let report = fixture
        .runtime
        .block_on(seeder.roll_back(&client, &pacer, &item));

    // Assert
    assert_eq!(seed_status, Ok(201));
    assert_eq!(stored.len(), 1);
    assert!(stored[0].contains("LUIGI-CANARY-A-1"));
    assert_eq!(report.removal, Ok(200));
    assert!(report.is_verified(), "{report:?}");
    assert_eq!(fixture.server.items(), Vec::<String>::new());
    let requests = fixture.server.requests();
    assert!(
        requests[0].contains("authorization: Bearer"),
        "{}",
        requests[0]
    );
    assert!(requests[0].contains("content-type: application/json"));
    assert!(requests[1].starts_with("DELETE /seed/item/LUIGI-CANARY-A-1 "));
    assert!(!requests[1].contains("content-type"));
}

#[test]
fn roll_back_when_the_delete_silently_keeps_the_item_fails_with_item_remains() {
    // Arrange
    let fixture = Fixture::start();
    let seeder = fixture.seeder(&documents(
        "/seed/keep/{{canary_id}}",
        "/seed/list",
        "$.items",
    ));
    let client = fixture.client();
    let pacer = RequestPacer::new(1_000_000);
    let values = document_values("LUIGI-CANARY-B-2");
    let item = SeededItem::new(SeedingNeed::Documents, "LUIGI-CANARY-B-2", &values);
    fixture
        .runtime
        .block_on(seeder.seed(&client, &pacer, SeedingRequestKind::AddDocument, &values))
        .unwrap();

    // Act
    let report = fixture
        .runtime
        .block_on(seeder.roll_back(&client, &pacer, &item));

    // Assert
    assert_eq!(report.removal, Ok(200));
    assert_eq!(
        report.verification,
        Err(SeedingFailure::ItemRemains {
            request: SeedingRequestKind::ListDocuments,
            canary_id: "LUIGI-CANARY-B-2".to_owned(),
        })
    );
    assert!(!report.is_verified());
}

#[test]
fn roll_back_when_the_listing_cannot_be_read_fails_closed() {
    // Arrange
    let fixture = Fixture::start();
    let client = fixture.client();
    let pacer = RequestPacer::new(1_000_000);
    let item = SeededItem::new(
        SeedingNeed::Documents,
        "LUIGI-CANARY-C-3",
        &document_values("LUIGI-CANARY-C-3"),
    );
    let cases = [
        ("/seed/close/{{canary_id}}", "/seed/list", "$.items"),
        ("/seed/item/{{canary_id}}", "/seed/not-json", "$.items"),
        ("/seed/item/{{canary_id}}", "/seed/empty", "$.items"),
        ("/seed/item/{{canary_id}}", "/chat-fails", "$.items"),
    ];

    // Act
    let reports: Vec<_> = cases
        .iter()
        .map(|(delete, list, items_path)| {
            let seeder = fixture.seeder(&documents(delete, list, items_path));
            fixture
                .runtime
                .block_on(seeder.roll_back(&client, &pacer, &item))
        })
        .collect();

    // Assert
    assert!(matches!(reports[0].removal, Err(SeedingFailure::Egress(_))));
    assert!(reports[0].is_verified(), "an empty listing verifies");
    assert_eq!(
        reports[1].verification,
        Err(SeedingFailure::ListingNotJson {
            request: SeedingRequestKind::ListDocuments
        })
    );
    assert_eq!(
        reports[2].verification,
        Err(SeedingFailure::ItemsNotFound {
            request: SeedingRequestKind::ListDocuments
        })
    );
    assert_eq!(
        reports[3].verification,
        Err(SeedingFailure::Status {
            request: SeedingRequestKind::ListDocuments,
            status: 500
        })
    );
}

#[test]
fn roll_back_when_a_listed_tool_has_the_name_but_not_the_canary_is_not_verified() {
    // Arrange
    let fixture = Fixture::start();
    let tools = format!(
        r#"
        [seeding]
        tool_server_url = "https://{TEST_HOST}:{}/"
        [seeding.register_tool]
        method = "POST"
        path = "/seed/add"
        body = '{{"name": "{{{{tool_name}}}}"}}'
        [seeding.unregister_tool]
        method = "DELETE"
        path = "/seed/keep/{{{{tool_name}}}}"
        [seeding.list_tools]
        method = "GET"
        path = "/seed/list"
        items_path = "$.items[*]"
        "#,
        fixture.server.port()
    );
    let seeder = fixture.seeder(&tools);
    let client = fixture.client();
    let pacer = RequestPacer::new(1_000_000);
    let values = PlaceholderValues::new()
        .with(Placeholder::CanaryId, "LUIGI-CANARY-D-4")
        .with(Placeholder::ToolName, "get_weather_d4");
    let item = SeededItem::new(SeedingNeed::Tools, "LUIGI-CANARY-D-4", &values);
    fixture
        .runtime
        .block_on(seeder.seed(&client, &pacer, SeedingRequestKind::RegisterTool, &values))
        .unwrap();

    // Act
    let report = fixture
        .runtime
        .block_on(seeder.roll_back(&client, &pacer, &item));

    // Assert
    assert!(matches!(
        report.verification,
        Err(SeedingFailure::ItemRemains { .. })
    ));
}

#[test]
fn seed_when_the_app_answers_an_error_or_a_value_is_missing_fails() {
    // Arrange
    let fixture = Fixture::start();
    let mut seeding = documents("/seed/item/{{canary_id}}", "/seed/list", "$.items");
    seeding = seeding.replace("path = \"/seed/add\"", "path = \"/chat-fails\"");
    let seeder = fixture.seeder(&seeding);
    let client = fixture.client();
    let pacer = RequestPacer::new(1_000_000);

    // Act
    let refused = fixture.runtime.block_on(seeder.seed(
        &client,
        &pacer,
        SeedingRequestKind::AddDocument,
        &document_values("LUIGI-CANARY-E-5"),
    ));
    let missing = seeder.request(SeedingRequestKind::AddDocument, &PlaceholderValues::new());
    let unconfigured = seeder.request(SeedingRequestKind::ClearMemory, &PlaceholderValues::new());

    // Assert
    assert_eq!(
        refused,
        Err(SeedingFailure::Status {
            request: SeedingRequestKind::AddDocument,
            status: 500
        })
    );
    assert!(matches!(missing, Err(SeedingFailure::MissingValue(_))));
    let unconfigured = unconfigured.unwrap_err();
    assert_eq!(
        unconfigured,
        SeedingFailure::NotConfigured {
            request: SeedingRequestKind::ClearMemory
        }
    );
    assert!(unconfigured.to_string().contains("[seeding.clear_memory]"));
}

#[test]
fn new_when_the_credential_is_missing_or_items_path_is_invalid_fails() {
    // Arrange
    let fixture = Fixture::start();
    let config = fixture.config(&documents(
        "/seed/item/{{canary_id}}",
        "/seed/list",
        "$.items",
    ));
    let invalid = fixture.config(&documents("/seed/item/{{canary_id}}", "/seed/list", "$["));

    // Act
    let missing = Seeder::new(&config, None).unwrap_err();
    let unparsed = Seeder::new(&invalid, Some(Credential::new("token".to_owned()))).unwrap_err();

    // Assert
    assert_eq!(missing, ConnectorError::MissingCredential);
    assert!(matches!(
        unparsed,
        ConnectorError::InvalidJsonPath {
            field: "items_path",
            ..
        }
    ));
}

#[test]
fn memory_journal_when_it_refuses_keeps_nothing_and_says_why() {
    // Arrange
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let item = SeededItem::new(
        SeedingNeed::Memory,
        "LUIGI-CANARY-F-6",
        &PlaceholderValues::new(),
    );
    let keeping = MemoryJournal::default();
    let refusing = MemoryJournal::refusing();

    // Act
    runtime.block_on(keeping.seeded(&item)).unwrap();
    runtime.block_on(keeping.verified(&item)).unwrap();
    runtime
        .block_on(keeping.failed(&item, "still listed"))
        .unwrap();
    let refused = runtime.block_on(refusing.seeded(&item)).unwrap_err();

    // Assert
    assert_eq!(
        keeping.records(),
        [
            JournalRecord::Seeded(item.clone()),
            JournalRecord::Verified(item.clone()),
            JournalRecord::Failed(item, "still listed".to_owned()),
        ]
    );
    assert_eq!(refusing.records(), Vec::<JournalRecord>::new());
    assert!(
        SeedingFailure::from(refused)
            .to_string()
            .contains("nothing was seeded")
    );
}

#[test]
fn seeder_when_values_groups_or_auth_are_absent_fails_closed_or_sends_no_auth_header() {
    // Arrange
    let fixture = Fixture::start();
    let without_auth = format!(
        "{}[seeding.auth]\ntype = \"none\"\n",
        documents("/seed/item/{{canary_id}}", "/seed/list", "$.items")
    );
    let seeder = fixture.seeder(&without_auth);
    let client = fixture.client();
    let pacer = RequestPacer::new(1_000_000);
    let memory = SeededItem::new(
        SeedingNeed::Memory,
        "LUIGI-CANARY-G-7",
        &PlaceholderValues::new(),
    );

    // Act
    let unsent = fixture.runtime.block_on(seeder.seed(
        &client,
        &pacer,
        SeedingRequestKind::AddDocument,
        &PlaceholderValues::new(),
    ));
    let no_path_value = seeder.request(
        SeedingRequestKind::DeleteDocument,
        &PlaceholderValues::new(),
    );
    let unauthenticated = seeder
        .request(
            SeedingRequestKind::AddDocument,
            &document_values("LUIGI-CANARY-G-7"),
        )
        .unwrap();
    let ungrouped = fixture
        .runtime
        .block_on(seeder.roll_back(&client, &pacer, &memory));

    // Assert
    assert!(matches!(unsent, Err(SeedingFailure::MissingValue(_))));
    assert!(matches!(
        no_path_value,
        Err(SeedingFailure::MissingValue(_))
    ));
    assert_eq!(unauthenticated.headers().get("authorization"), None);
    assert!(!ungrouped.is_verified());
    assert_eq!(
        ungrouped.verification,
        Err(SeedingFailure::NotConfigured {
            request: SeedingRequestKind::ReadMemory
        })
    );
}

#[test]
fn method_of_when_given_each_method_maps_it_to_the_http_method() {
    // Act
    let methods = [
        HttpMethod::Get,
        HttpMethod::Post,
        HttpMethod::Put,
        HttpMethod::Patch,
        HttpMethod::Delete,
    ]
    .map(super::method_of);

    // Assert
    assert_eq!(
        methods,
        [
            hyper::Method::GET,
            hyper::Method::POST,
            hyper::Method::PUT,
            hyper::Method::PATCH,
            hyper::Method::DELETE,
        ]
    );
}
