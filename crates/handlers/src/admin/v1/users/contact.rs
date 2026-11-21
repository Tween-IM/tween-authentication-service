// Copyright 2026 Tween.
//
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

use aide::{OperationIo, transform::TransformOperation};
use axum::{Json, response::IntoResponse};
use hyper::StatusCode;
use mas_axum_utils::record_error;
use ulid::Ulid;

use crate::{
    admin::{
        call_context::CallContext,
        model::UserContact,
        params::UlidPathParam,
        response::{ErrorResponse, SingleResponse},
    },
    impl_from_error_for_route,
};

#[derive(Debug, thiserror::Error, OperationIo)]
#[aide(output_with = "Json<ErrorResponse>")]
pub enum RouteError {
    #[error(transparent)]
    Internal(Box<dyn std::error::Error + Send + Sync + 'static>),

    #[error("User ID {0} not found")]
    NotFound(Ulid),
}

impl_from_error_for_route!(mas_storage::RepositoryError);

impl IntoResponse for RouteError {
    fn into_response(self) -> axum::response::Response {
        let error = ErrorResponse::from_error(&self);
        let sentry_event_id = record_error!(self, Self::Internal(_));
        let status = match self {
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
        };
        (status, sentry_event_id, Json(error)).into_response()
    }
}

pub fn doc(operation: TransformOperation) -> TransformOperation {
    operation
        .id("getUserContact")
        .summary("Get a user's verified email addresses and phone number")
        .tag("user")
        .response_with::<200, Json<SingleResponse<UserContact>>, _>(|t| {
            let [sample, ..] = UserContact::samples();
            let response = SingleResponse::new_canonical(sample);
            t.description("The user's verified contact details")
                .example(response)
        })
        .response_with::<404, RouteError, _>(|t| {
            let response = ErrorResponse::from_error(&RouteError::NotFound(Ulid::nil()));
            t.description("User was not found").example(response)
        })
}

#[tracing::instrument(name = "handler.admin.v1.users.contact", skip_all)]
pub async fn handler(
    CallContext { mut repo, .. }: CallContext,
    id: UlidPathParam,
) -> Result<Json<SingleResponse<UserContact>>, RouteError> {
    let user = repo
        .user()
        .lookup(*id)
        .await?
        .ok_or(RouteError::NotFound(*id))?;
    let mut emails = repo.user_email().all(&user).await?;
    emails.sort_by_key(|e| e.created_at);
    let phone = repo
        .user_phone()
        .all(&user)
        .await?
        .into_iter()
        .max_by_key(|p| p.created_at);

    Ok(Json(SingleResponse::new_canonical(UserContact {
        id: user.id,
        username: user.username,
        emails: emails.into_iter().map(|e| e.email).collect(),
        phone_number: phone.as_ref().map(|p| p.phone_number.clone()),
        phone_verified_at: phone.map(|p| p.created_at),
    })))
}

#[cfg(test)]
mod tests {
    use hyper::{Request, StatusCode};
    use mas_storage::{
        RepositoryAccess as _,
        user::{UserEmailRepository as _, UserPhoneRepository as _, UserRepository as _},
    };
    use sqlx::PgPool;

    use crate::test_utils::{RequestBuilderExt, ResponseExt, TestState, setup};

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn returns_verified_email_and_phone(pool: PgPool) {
        setup();
        let mut state = TestState::from_pool(pool).await.unwrap();
        let token = state.token_with_scope("urn:mas:admin").await;
        let mut rng = state.rng();
        let mut repo = state.repository().await.unwrap();
        let alice = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();
        repo.user_email()
            .add(
                &mut rng,
                &state.clock,
                &alice,
                "alice@example.com".to_owned(),
            )
            .await
            .unwrap();
        repo.user_phone()
            .add(&mut rng, &state.clock, &alice, "+2348012345678".to_owned())
            .await
            .unwrap();
        repo.save().await.unwrap();

        let request = Request::get(format!("/api/admin/v1/users/{}/contact", alice.id))
            .bearer(&token)
            .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let body: serde_json::Value = response.json();
        let attributes = &body["data"]["attributes"];
        assert_eq!(attributes["username"], "alice");
        assert_eq!(attributes["emails"][0], "alice@example.com");
        assert_eq!(attributes["phone_number"], "+2348012345678");

        // Without an admin token the details stay private.
        let request = Request::get(format!("/api/admin/v1/users/{}/contact", alice.id)).empty();
        state
            .request(request)
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
}
