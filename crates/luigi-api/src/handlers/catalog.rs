//! The catalog: categories and plans of the server's folders.
#![expect(
    clippy::missing_errors_doc,
    reason = "every handler answers its errors as problem details, described in the OpenAPI document"
)]

use axum::extract::State;
use luigi_app::{
    plans::{GetPlan, GetPlanInput, GetPlanText, ListCategories, ListPlans},
    stores::Stores,
};
use luigi_core::primitives::ids::PlanId;

use super::{Answer, Shared, ok};
use crate::{
    extract::{ApiPath, ApiQuery},
    parameters::PlansQuery,
    problem::{INVALID_REQUEST, Problem},
};

/// `GET /catalog/categories`.
pub async fn list_categories<S: Stores>(State(state): State<Shared<S>>) -> Answer {
    ListCategories::run(&state.sources)
        .map_err(Problem::from)
        .and_then(|categories| ok(&categories))
}

/// `GET /catalog/plans`.
pub async fn list_plans<S: Stores>(
    State(state): State<Shared<S>>,
    ApiQuery(query): ApiQuery<PlansQuery>,
) -> Answer {
    ListPlans::run(&luigi_app::plans::ListPlansInput {
        sources: state.sources.clone(),
        category: query.category,
    })
    .map_err(Problem::from)
    .and_then(|plans| ok(&plans))
}

/// The input of a plan route: the plan ID built from its two path segments.
fn plan_input<S: Stores>(
    state: &Shared<S>,
    category: &str,
    plan: &str,
) -> Result<GetPlanInput, Problem> {
    PlanId::new(format!("{category}/{plan}"))
        .map_err(|error| Problem::new(INVALID_REQUEST, error.to_string()))
        .map(|plan_id| GetPlanInput {
            sources: state.sources.clone(),
            plan_id,
        })
}

/// `GET /catalog/plans/{category}/{plan}`.
pub async fn get_plan<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath((category, plan)): ApiPath<(String, String)>,
) -> Answer {
    plan_input(&state, &category, &plan)
        .and_then(|input| GetPlan::run(&input).map_err(Problem::from))
        .and_then(|plan| ok(&plan))
}

/// `GET /catalog/plans/{category}/{plan}/text`: the plan's sections as structured plain text
/// (ADR-0066 d); never HTML.
pub async fn get_plan_text<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath((category, plan)): ApiPath<(String, String)>,
) -> Answer {
    plan_input(&state, &category, &plan)
        .and_then(|input| GetPlanText::run(&input).map_err(Problem::from))
        .and_then(|text| ok(&text))
}
