//! The public build has no CN Security plans, companies or paid targets (they
//! belong to the cloud service): these stand in for them, and every run is
//! allowed, as on the local app.

use axum::http::StatusCode;
use axum::Json;

use crate::auth::AuthUser;
use crate::{App, ErrorResp};

type Fail = (StatusCode, Json<ErrorResp>);

pub(crate) mod org {
    use super::*;

    /// No plan is needed to run.
    pub(crate) async fn access_refusal(_app: &App, _user: &AuthUser) -> Option<Fail> {
        None
    }
}

pub(crate) mod slots {
    use super::*;

    /// Targets aren't sold here: nothing to claim.
    pub(crate) async fn claim_for_run(_app: &App, _user: &AuthUser, _target: &str) -> Result<(), Fail> {
        Ok(())
    }
}
