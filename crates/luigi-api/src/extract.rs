//! Extractors whose refusals are problem details: a query, path parameters and a JSON body
//! that cannot be read answer `400`, `413` or `415` with what to fix (ADR-0065).

use axum::{
    extract::{
        FromRequest, FromRequestParts, Json, Path, Query, Request,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{StatusCode, request::Parts},
};
use serde::de::DeserializeOwned;

use crate::problem::{
    BODY_TOO_LARGE, INVALID_REQUEST, Problem, ProblemKind, UNSUPPORTED_MEDIA_TYPE,
};

/// A query string read into `T`; unknown parameters are refused where `T` says so.
#[derive(Debug)]
pub struct ApiQuery<T>(pub T);

/// Path parameters read into `T`.
#[derive(Debug)]
pub struct ApiPath<T>(pub T);

/// A JSON body read into `T`.
#[derive(Debug)]
pub struct ApiJson<T>(pub T);

/// The problem kind of a refused body: its status decides.
fn body_kind(status: StatusCode) -> ProblemKind {
    match status {
        StatusCode::PAYLOAD_TOO_LARGE => BODY_TOO_LARGE,
        StatusCode::UNSUPPORTED_MEDIA_TYPE => UNSUPPORTED_MEDIA_TYPE,
        _ => INVALID_REQUEST,
    }
}

/// The problem of a refused query.
fn query_problem(rejection: &QueryRejection) -> Problem {
    Problem::new(INVALID_REQUEST, rejection.body_text())
}

/// The problem of refused path parameters.
fn path_problem(rejection: &PathRejection) -> Problem {
    Problem::new(INVALID_REQUEST, rejection.body_text())
}

/// The problem of a refused body.
fn json_problem(rejection: &JsonRejection) -> Problem {
    Problem::new(body_kind(rejection.status()), rejection.body_text())
}

impl<T: DeserializeOwned, S: Send + Sync> FromRequestParts<S> for ApiQuery<T> {
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Problem> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(value)| Self(value))
            .map_err(|rejection| query_problem(&rejection))
    }
}

impl<T: DeserializeOwned + Send, S: Send + Sync> FromRequestParts<S> for ApiPath<T> {
    type Rejection = Problem;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Problem> {
        Path::<T>::from_request_parts(parts, state)
            .await
            .map(|Path(value)| Self(value))
            .map_err(|rejection| path_problem(&rejection))
    }
}

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for ApiJson<T> {
    type Rejection = Problem;

    async fn from_request(request: Request, state: &S) -> Result<Self, Problem> {
        Json::<T>::from_request(request, state)
            .await
            .map(|Json(value)| Self(value))
            .map_err(|rejection| json_problem(&rejection))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_kind_when_the_status_is_known_picks_its_problem() {
        assert_eq!(body_kind(StatusCode::PAYLOAD_TOO_LARGE), BODY_TOO_LARGE);
        assert_eq!(
            body_kind(StatusCode::UNSUPPORTED_MEDIA_TYPE),
            UNSUPPORTED_MEDIA_TYPE
        );
        assert_eq!(body_kind(StatusCode::UNPROCESSABLE_ENTITY), INVALID_REQUEST);
    }
}
