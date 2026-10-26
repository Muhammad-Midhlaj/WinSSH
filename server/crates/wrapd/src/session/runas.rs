//! Run-as token selection for `execute` (PROTOCOL.md 13.7, 16.2, 16.3, 16.6).

use std::sync::Arc;

use wrap_proto::envelope::{ErrorCode, ErrorObject};
use wrap_proto::messages::{RunAs, ServiceProfile};

use super::Session;
use crate::app::AppContext;
use crate::win::sid::Sid as WinSid;
use crate::win::token::{self, RestrictOpts, Token};
use crate::win::winsta;

/// `ERROR_LOGON_TYPE_NOT_GRANTED` (16.3: reported as `internal`, "logon type not granted").
const ERROR_LOGON_TYPE_NOT_GRANTED: i32 = 1385;

/// The token a child runs under.
#[derive(Debug, Clone)]
pub struct RunAsToken {
    /// The primary token passed to `CreateProcessAsUserW`.
    pub token: Arc<Token>,
    /// Apply the 16.3 invariant (`TokenUser != SYSTEM`, `TokenElevation == 0`) before spawning.
    pub check_unprivileged: bool,
    /// `S-1-…` of the token user (audit `result.run_as_sid`).
    pub user_sid: String,
}

fn internal(msg: impl Into<String>) -> ErrorObject {
    ErrorObject::new(ErrorCode::Internal, msg)
}

fn logon_error(e: &std::io::Error) -> ErrorObject {
    if e.raw_os_error() == Some(ERROR_LOGON_TYPE_NOT_GRANTED) {
        internal("logon type not granted")
    } else {
        internal(format!("logon failed: {e}"))
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, ErrorObject> + Send + 'static,
) -> Result<T, ErrorObject> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| internal(format!("token task failed: {e}")))?
}

impl Session {
    /// The run-as token for `run_as`/`elevated` (16.3). The caller has already checked
    /// `run_as_allowed`, `elevation_allowed` and the `user:` requirement of `elevated`.
    pub async fn run_as_token(
        self: &Arc<Self>,
        ctx: &Arc<AppContext>,
        run_as: &RunAs,
        elevated: bool,
    ) -> Result<RunAsToken, ErrorObject> {
        let virtual_like = ctx.run.profile == ServiceProfile::Virtual || ctx.dev();
        if elevated && virtual_like {
            return Err(ErrorObject::new(
                ErrorCode::ElevationUnavailable,
                "elevation is unavailable under the virtual service profile",
            ));
        }
        let (token, check) = match run_as {
            RunAs::Service => (Arc::clone(&ctx.ids.service_primary), false),
            RunAs::Restricted if virtual_like => {
                let (t, _) = ctx
                    .ids
                    .shared_restricted
                    .clone()
                    .ok_or_else(|| internal("no restricted token is available"))?;
                (t, true)
            }
            RunAs::Restricted => (self.restricted_from_runner(ctx).await?, true),
            RunAs::Runner => {
                let runner = self.runner.as_ref().ok_or_else(|| {
                    ErrorObject::new(
                        ErrorCode::PolicyDenied,
                        "run_as runner is not available under this profile",
                    )
                })?;
                (Arc::clone(&runner.token), true)
            }
            RunAs::User(name) => {
                if virtual_like {
                    return Err(ErrorObject::new(
                        ErrorCode::ElevationUnavailable,
                        "run_as user:<name> is unavailable under the virtual service profile",
                    ));
                }
                let (limited, full) = self.user_tokens(ctx, name).await?;
                if elevated {
                    let full = full.ok_or_else(|| {
                        ErrorObject::new(
                            ErrorCode::ElevationUnavailable,
                            format!("{name} is not an administrator: no full token is obtainable"),
                        )
                    })?;
                    (full, false)
                } else {
                    (limited, true)
                }
            }
        };
        let t = Arc::clone(&token);
        let user_sid = blocking(move || {
            t.user_sid()
                .map(|s| s.to_string())
                .map_err(|e| internal(format!("token query failed: {e}")))
        })
        .await?;
        Ok(RunAsToken {
            token,
            check_unprivileged: check,
            user_sid,
        })
    }

    /// `restricted` under `system`: the runner token de-elevated (16.3), once per session.
    async fn restricted_from_runner(
        self: &Arc<Self>,
        ctx: &Arc<AppContext>,
    ) -> Result<Arc<Token>, ErrorObject> {
        let mut cache = self.runas.lock().await;
        if let Some(t) = &cache.restricted {
            return Ok(Arc::clone(t));
        }
        let runner = self
            .runner
            .as_ref()
            .ok_or_else(|| internal("no runner logon for this session"))?;
        let base = Arc::clone(&runner.token);
        let logon_sid = runner.logon_sid.clone();
        let service_sid = ctx.ids.service_sid.clone();
        let t = blocking(move || {
            let t = base
                .restricted(&RestrictOpts::de_elevate())
                .map_err(|e| internal(format!("restricted token: {e}")))?;
            t.set_default_dacl(&token::default_dacl_aces(&logon_sid, &service_sid))
                .map_err(|e| internal(format!("default DACL: {e}")))?;
            Ok(Arc::new(t))
        })
        .await?;
        cache.restricted = Some(Arc::clone(&t));
        Ok(t)
    }

    /// `user:<name>` (16.3): one S4U logon per name per session, the limited/full pipeline, the
    /// default DACL, the scratch ACE (12.5) and the window-station ACEs (16.6) on first use.
    async fn user_tokens(
        self: &Arc<Self>,
        ctx: &Arc<AppContext>,
        name: &str,
    ) -> Result<(Arc<Token>, Option<Arc<Token>>), ErrorObject> {
        let key = name.to_uppercase();
        let mut cache = self.runas.lock().await;
        if let Some((l, f, _)) = cache.users.get(&key) {
            return Ok((Arc::clone(l), f.clone()));
        }
        let user = name.to_owned();
        let domain = ctx.ids.computer_name.clone();
        let service_sid = ctx.ids.service_sid.clone();
        let (limited, full, logon_sid) = blocking(move || {
            let (u, d) = match user.split_once('\\') {
                Some((d, u)) => (u.to_owned(), d.to_owned()),
                None => (user.clone(), domain),
            };
            let logon = token::Token::s4u_batch_logon(&u, &d).map_err(|e| logon_error(&e))?;
            let pair = token::derive_user_tokens(&logon)
                .map_err(|e| internal(format!("token derivation failed: {e}")))?;
            let aces = token::default_dacl_aces(&logon.logon_sid, &service_sid);
            pair.limited
                .set_default_dacl(&aces)
                .map_err(|e| internal(format!("default DACL: {e}")))?;
            if let Some(f) = &pair.full {
                f.set_default_dacl(&aces)
                    .map_err(|e| internal(format!("default DACL: {e}")))?;
            }
            winsta::grant(&logon.logon_sid)
                .map_err(|e| internal(format!("window station ACL: {e}")))?;
            Ok((pair.limited, pair.full, logon.logon_sid))
        })
        .await?;
        self.winsta_grants.lock().insert(logon_sid.to_string());
        let scratch = Arc::clone(&self.scratch);
        let sid_for_acl: WinSid = logon_sid.clone();
        blocking(move || {
            scratch
                .grant(&sid_for_acl)
                .map_err(|e| internal(format!("scratch ACL: {e}")))
        })
        .await?;
        cache
            .users
            .insert(key, (Arc::clone(&limited), full.clone(), logon_sid));
        Ok((limited, full))
    }
}
