//! Per-session principal registration.
//!
//! Roles are registered once at startup (see [`crate::register_role`]); a
//! When a session starts, [`SessionRegistrar`] upserts the session's principal.
//! Iron-control owns default role assignment for brand-new principals, while
//! existing principals keep their current assignments so operator revocations
//! in console or ``centaur-perms`` remain sticky. The principal is derived from
//! the thread key (see [`crate::derive_principal`]).

use std::collections::BTreeMap;

use serde_json::Value;

use crate::IronControlClient;
use crate::error::{IronControlError, Result};
use crate::models::{Principal, PrincipalInput, SlackChannelPermissionInput};
use crate::principal::{
    PrincipalRef, SLACK_CHANNEL_KIND, SLACK_DM_KIND, derive_github_requester_principal,
    derive_principal_with_slack_team, derive_slack_requester_principal, is_direct_message,
    slack_conversation_id,
};

pub const SLACK_SEARCH_EPOCH_LABEL: &str = "centaur.slack_search_epoch";

pub fn configured_slack_search_epoch() -> Option<String> {
    std::env::var("SLACK_SEARCH_EPOCH")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Whether Slack channels and users the API has never seen are created
/// already enrolled in the configured epoch instead of being refused. The
/// console attaches the epoch's isolated role in place of the default roles
/// when it creates a principal carrying the label, so a new identity never
/// holds the broad default role, even briefly.
pub fn configured_slack_search_auto_enroll() -> bool {
    std::env::var("SLACK_SEARCH_AUTO_ENROLL")
        .is_ok_and(|value| matches!(value.trim(), "1" | "true" | "TRUE" | "True"))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct SessionPrincipalMetadata<'a> {
    actor_user_id: Option<&'a str>,
    slack_team_id: Option<&'a str>,
    slack_user_email: Option<&'a str>,
    conversation_name: Option<&'a str>,
}

impl<'a> SessionPrincipalMetadata<'a> {
    fn from_session_metadata(metadata: Option<&'a Value>) -> Self {
        let Some(metadata) = metadata else {
            return Self::default();
        };
        Self {
            actor_user_id: metadata
                .get("slack_user_id")
                .or_else(|| metadata.get("aad_object_id"))
                .or_else(|| metadata.get("user_id"))
                .and_then(Value::as_str),
            slack_team_id: metadata.get("slack_team_id").and_then(Value::as_str),
            slack_user_email: metadata.get("slack_user_email").and_then(Value::as_str),
            conversation_name: metadata
                .get("slack_conversation_name")
                .or_else(|| metadata.get("discord_conversation_name"))
                .or_else(|| metadata.get("linear_conversation_name"))
                .or_else(|| metadata.get("teams_conversation_name"))
                .and_then(Value::as_str),
        }
    }
}

/// Registers a session's principal against iron-control at session start.
///
/// Cheap to clone (the inner [`IronControlClient`] shares a connection pool),
/// so it can live on a shared runtime handle.
#[derive(Clone, Debug)]
pub struct SessionRegistrar {
    client: IronControlClient,
    slack_search_epoch: Option<String>,
    slack_search_auto_enroll: bool,
}

impl SessionRegistrar {
    pub fn new(client: IronControlClient) -> Self {
        Self {
            client,
            slack_search_epoch: configured_slack_search_epoch(),
            slack_search_auto_enroll: configured_slack_search_auto_enroll(),
        }
    }

    /// Upsert the principal for ``thread_key`` using the session metadata the
    /// ingress supplied. Returns the upserted principal record (its ``id`` is
    /// the OID) so callers can bind the session's egress proxy to the same
    /// identity.
    ///
    /// Re-registering an existing channel/user refreshes identity metadata but
    /// leaves its role assignments to iron-control.
    pub async fn register_session(
        &self,
        thread_key: &str,
        metadata: Option<&Value>,
    ) -> Result<Principal> {
        self.resolve_session(thread_key, metadata, true).await
    }

    /// Resolve a session principal, optionally creating it when absent.
    ///
    /// With `create_if_missing` disabled, an existing principal is returned
    /// without a create-capable foreign-ID upsert. This keeps preapproved-only
    /// admission fail-closed even if an operator concurrently deletes it.
    pub async fn resolve_session(
        &self,
        thread_key: &str,
        metadata: Option<&Value>,
        create_if_missing: bool,
    ) -> Result<Principal> {
        let metadata = SessionPrincipalMetadata::from_session_metadata(metadata);
        let principal = derive_principal_with_slack_team(
            thread_key,
            metadata.actor_user_id,
            metadata.slack_team_id,
            metadata.conversation_name,
        )?;
        let mut input = principal.to_principal_input();
        apply_slack_dm_email(thread_key, metadata.slack_user_email, &mut input);
        let existing = self.merge_existing_labels(&mut input).await?;
        self.admit_slack_search_principal(thread_key, &mut input, existing.is_some())?;
        let mut slack_permission = session_slack_permission(thread_key, &input, existing.is_some());
        // Enrollment is sticky even while rollout is disabled. Re-registering
        // a DM must not silently restore its retired read capabilities.
        if input.labels.contains_key(SLACK_SEARCH_EPOCH_LABEL)
            && let Some(permission) = slack_permission.as_mut()
        {
            permission.history_enabled = false;
            permission.download_enabled = false;
        }
        let record = match principal_write(existing, create_if_missing) {
            PrincipalWrite::UseExisting(record) => record,
            PrincipalWrite::Upsert => self.client.refresh_principal(&input).await?,
            PrincipalWrite::Reject => {
                return Err(IronControlError::SessionPrincipalNotPreapproved {
                    foreign_id: input.foreign_id,
                });
            }
        };
        if let Some(permission) = slack_permission {
            self.client
                .refresh_slack_channel_permission(&record.id, &permission)
                .await?;
        }
        Ok(record)
    }

    /// Bind the principal of the human requesting this turn, resolved from the
    /// execute metadata (see [`requester_plan`]): fetched for authenticated
    /// Console executions and upserted for Slack channel and GitHub turns.
    /// Returns ``Ok(None)`` when the metadata carries no eligible requester.
    /// For Slack that includes DM threads (the conversation principal already
    /// is the user's) and requesters not proven to belong to the Slack app's
    /// home team, which prevents Slack Connect users from supplying requester
    /// credentials to a shared channel turn.
    ///
    /// Unlike [`Self::register_session`], this never writes Slack channel
    /// permissions: the requester principal only scopes proxy credentials, and
    /// the conversation principal already owns the thread's Slack permission.
    /// Roles are left to iron-control's default assignment, as for sessions.
    pub async fn register_requester(
        &self,
        thread_key: &str,
        metadata: Option<&Value>,
    ) -> Result<Option<Principal>> {
        self.resolve_requester(thread_key, metadata, true).await
    }

    /// Resolve the human requesting a turn. When creation is disabled, a
    /// missing derived requester is omitted so an approved conversation can
    /// proceed without implicitly approving that user for a future DM.
    pub async fn resolve_requester(
        &self,
        thread_key: &str,
        metadata: Option<&Value>,
        create_if_missing: bool,
    ) -> Result<Option<Principal>> {
        let Some(metadata) = metadata else {
            return Ok(None);
        };
        match requester_plan(thread_key, metadata) {
            None => Ok(None),
            // The console owns console-user principals: fetch, never upsert.
            Some(RequesterPlan::FetchExisting(foreign_id)) => {
                self.client.get_principal(&foreign_id).await.map(Some)
            }
            Some(RequesterPlan::UpsertDerived(principal)) => {
                let mut input = principal.to_principal_input();
                set_slack_email(
                    &mut input,
                    metadata.get("slack_user_email").and_then(Value::as_str),
                );
                let existing = self.merge_existing_labels(&mut input).await?;
                if existing.is_none() && !create_if_missing {
                    return Ok(None);
                }
                self.admit_slack_search_principal(thread_key, &mut input, existing.is_some())?;
                match principal_write(existing, create_if_missing) {
                    PrincipalWrite::UseExisting(principal) => Ok(Some(principal)),
                    PrincipalWrite::Upsert => {
                        Ok(Some(self.client.refresh_principal(&input).await?))
                    }
                    PrincipalWrite::Reject => Ok(None),
                }
            }
        }
    }

    pub async fn get_principal(&self, principal: &str) -> Result<Principal> {
        self.client.get_principal(principal).await
    }

    /// The Slack search enrollment gate, run before any write. With an epoch
    /// configured, a Slack principal must carry the matching label. When
    /// auto-enroll is on, a Slack channel or user the console has never seen
    /// is stamped with the label instead of refused, which makes the console
    /// create it on the epoch's isolated role. A principal that already
    /// exists without the label still fails closed: it may hold the broad
    /// default role, and migrating it is an operator decision.
    fn admit_slack_search_principal(
        &self,
        thread_key: &str,
        input: &mut PrincipalInput,
        exists: bool,
    ) -> Result<()> {
        let Some(epoch) = self
            .slack_search_epoch
            .as_ref()
            .filter(|_| thread_key.starts_with("slack:"))
        else {
            return Ok(());
        };
        if input.labels.get(SLACK_SEARCH_EPOCH_LABEL) == Some(epoch) {
            return Ok(());
        }
        let slack_kind = matches!(
            input.kind.as_deref(),
            Some(SLACK_CHANNEL_KIND | SLACK_DM_KIND)
        );
        if self.slack_search_auto_enroll && !exists && slack_kind {
            input
                .labels
                .insert(SLACK_SEARCH_EPOCH_LABEL.to_owned(), epoch.clone());
            return Ok(());
        }
        Err(IronControlError::SlackSearchEnrollmentRequired)
    }

    /// Fold an existing principal's labels under the freshly derived ones so
    /// labels an operator or the console added survive re-registration.
    /// Returns the existing record when one was found.
    async fn merge_existing_labels(&self, input: &mut PrincipalInput) -> Result<Option<Principal>> {
        let existing = match self.client.get_principal(&input.foreign_id).await {
            Ok(existing) => existing,
            Err(error) if error.is_not_found() => return Ok(None),
            Err(error) => return Err(error),
        };
        merge_labels(&existing.labels, input);
        Ok(Some(existing))
    }
}

/// Fold ``existing`` labels under ``input``'s, so freshly derived labels win
/// while labels added by an operator or the console survive re-registration.
fn merge_labels(existing: &BTreeMap<String, String>, input: &mut PrincipalInput) {
    let mut labels = existing.clone();
    labels.extend(std::mem::take(&mut input.labels));
    input.labels = labels;
}

/// How a derived principal is resolved against iron-control.
#[derive(Debug, Eq, PartialEq)]
enum PrincipalWrite {
    /// Return the existing record without a create-capable upsert.
    UseExisting(Principal),
    /// Upsert the derived identity (creating it, or refreshing its metadata).
    Upsert,
    /// The principal is absent and may not be created.
    Reject,
}

fn principal_write(existing: Option<Principal>, create_if_missing: bool) -> PrincipalWrite {
    match (existing, create_if_missing) {
        (_, true) => PrincipalWrite::Upsert,
        (Some(existing), false) => PrincipalWrite::UseExisting(existing),
        (None, false) => PrincipalWrite::Reject,
    }
}

/// The Slack permission a session registration writes. New principals get
/// their channel's permission; existing channel principals keep operator edits,
/// while DM user principals are refreshed so each DM stays reachable.
fn session_slack_permission(
    thread_key: &str,
    input: &PrincipalInput,
    exists: bool,
) -> Option<SlackChannelPermissionInput> {
    let permission = slack_permission_for_thread(
        thread_key,
        input.slack_channel_id.as_deref(),
        input.slack_user_id.as_deref(),
    )?;
    (!exists || is_direct_message(Some(&permission.channel_id))).then_some(permission)
}

/// How a turn's requester principal is resolved from the execute metadata.
/// Adding a source is one arm here, not another branch in the registrar.
#[derive(Debug)]
enum RequesterPlan {
    /// Fetch a principal the console service provisioned for its
    /// authenticated user. The API server strips this metadata field from
    /// every caller except the authenticated Console service, so checking the
    /// field also covers Console replies to non-Console threads.
    FetchExisting(String),
    /// Upsert the api-rs-owned per-user principal derived from the ingress's
    /// verified actor identity (Slack channel turns, GitHub turns).
    UpsertDerived(PrincipalRef),
}

fn requester_plan(thread_key: &str, metadata: &Value) -> Option<RequesterPlan> {
    if metadata.get("requester_principal_foreign_id").is_some() {
        let foreign_id = metadata
            .get("requester_principal_foreign_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|foreign_id| !foreign_id.is_empty())?;
        return Some(RequesterPlan::FetchExisting(foreign_id.to_owned()));
    }
    // githubbot forwards the comment author (`user_id`, `user_name`) from the
    // signature-verified webhook payload. Let the derivation helper recognize
    // every GitHub-owned session family, including work sessions.
    if let Some(principal) = metadata
        .get("user_id")
        .and_then(Value::as_str)
        .and_then(|user_id| {
            derive_github_requester_principal(
                thread_key,
                user_id,
                metadata.get("user_name").and_then(Value::as_str),
            )
        })
    {
        return Some(RequesterPlan::UpsertDerived(principal));
    }
    let slack_team_id = eligible_slack_requester_team(metadata)?;
    let slack_user_id = metadata.get("slack_user_id").and_then(Value::as_str)?;
    derive_slack_requester_principal(
        thread_key,
        slack_user_id,
        slack_team_id,
        metadata.get("slack_display_name").and_then(Value::as_str),
    )
    .map(RequesterPlan::UpsertDerived)
}

fn eligible_slack_requester_team(metadata: &Value) -> Option<&str> {
    let requester_team = metadata
        .get("slack_team_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|team| !team.is_empty())?;
    let home_team = metadata
        .get("slack_home_team_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|team| !team.is_empty())?;
    (requester_team == home_team).then_some(requester_team)
}

fn slack_permission_for_thread(
    thread_key: &str,
    slack_channel_id: Option<&str>,
    slack_user_id: Option<&str>,
) -> Option<SlackChannelPermissionInput> {
    if let Some(channel_id) = slack_channel_id {
        let channel_id = channel_id.trim();
        return (!is_direct_message(Some(channel_id)))
            .then(|| slack_permission(channel_id.to_owned()));
    }

    slack_user_id?;
    let conversation_id = slack_conversation_id(thread_key)?;
    is_direct_message(Some(conversation_id)).then(|| slack_permission(conversation_id.to_owned()))
}

fn apply_slack_dm_email(
    thread_key: &str,
    slack_user_email: Option<&str>,
    input: &mut PrincipalInput,
) {
    let Some(conversation_id) = slack_conversation_id(thread_key) else {
        return;
    };
    if is_direct_message(Some(conversation_id)) {
        set_slack_email(input, slack_user_email);
    }
}

/// Stamp ``slack_email`` on a user principal, skipping blank emails. Shared by
/// the DM session path and the channel requester path so a user carries the
/// same identity either way.
fn set_slack_email(input: &mut PrincipalInput, slack_user_email: Option<&str>) {
    let Some(email) = slack_user_email
        .map(str::trim)
        .filter(|email| !email.is_empty())
    else {
        return;
    };
    if input.slack_user_id.is_some() {
        input.slack_email = Some(email.to_owned());
    }
}

fn slack_permission(channel_id: String) -> SlackChannelPermissionInput {
    SlackChannelPermissionInput {
        channel_id,
        upload_enabled: true,
        download_enabled: true,
        history_enabled: true,
    }
}

#[cfg(test)]
mod tests {
    use crate::{PrincipalDerivationError, derive_principal};
    use serde_json::json;

    use super::*;
    use crate::models::IdentityInput;

    #[test]
    fn session_principal_metadata_prefers_slack_user_then_teams_ids() {
        assert_eq!(
            SessionPrincipalMetadata::from_session_metadata(Some(&json!({
                "slack_user_id": "U1",
                "aad_object_id": "aad-user-1",
                "user_id": "teams-user-1"
            })))
            .actor_user_id,
            Some("U1")
        );
        assert_eq!(
            SessionPrincipalMetadata::from_session_metadata(Some(&json!({
                "aad_object_id": "aad-user-1",
                "user_id": "teams-user-1"
            })))
            .actor_user_id,
            Some("aad-user-1")
        );
        assert_eq!(
            SessionPrincipalMetadata::from_session_metadata(Some(&json!({
                "user_id": "teams-user-1"
            })))
            .actor_user_id,
            Some("teams-user-1")
        );
    }

    #[test]
    fn session_principal_metadata_accepts_teams_name() {
        assert_eq!(
            SessionPrincipalMetadata::from_session_metadata(Some(&json!({
                "teams_conversation_name": "Casey Harper"
            })))
            .conversation_name,
            Some("Casey Harper")
        );
    }

    #[test]
    fn session_principal_metadata_carries_slack_team_id() {
        assert_eq!(
            SessionPrincipalMetadata::from_session_metadata(Some(&json!({
                "slack_team_id": "T123"
            })))
            .slack_team_id,
            Some("T123")
        );
    }

    #[test]
    fn session_principal_metadata_carries_slack_user_email() {
        assert_eq!(
            SessionPrincipalMetadata::from_session_metadata(Some(&json!({
                "slack_user_email": "ada@example.com"
            })))
            .slack_user_email,
            Some("ada@example.com")
        );
    }

    #[test]
    fn slack_dm_email_applies_only_to_dm_user_principals() {
        let mut dm_input = derive_principal("slack:T123:D123:ts", Some("U123"), None)
            .expect("DM principal should be derivable")
            .to_principal_input();
        apply_slack_dm_email(
            "slack:T123:D123:1773364194.179929",
            Some(" ada@example.com "),
            &mut dm_input,
        );
        assert_eq!(dm_input.slack_email.as_deref(), Some("ada@example.com"));

        let mut channel_input = derive_principal("slack:T123:C123:ts", Some("U123"), None)
            .expect("channel principal should be derivable")
            .to_principal_input();
        apply_slack_dm_email(
            "slack:T123:C123:1773364194.179929",
            Some("ada@example.com"),
            &mut channel_input,
        );
        assert_eq!(channel_input.slack_email, None);
    }

    #[tokio::test]
    async fn register_session_rejects_slack_dm_without_team_id() {
        let registrar = SessionRegistrar::new(unconnected_client());
        let metadata = json!({ "slack_user_id": "U123" });

        let error = registrar
            .register_session("slack:D123:1773364194.179929", Some(&metadata))
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            IronControlError::PrincipalDerivation(PrincipalDerivationError::MissingSlackTeamId)
        ));
    }

    #[tokio::test]
    async fn register_session_rejects_slack_dm_without_user_id() {
        let registrar = SessionRegistrar::new(unconnected_client());
        let metadata = json!({ "slack_team_id": "T123" });

        let error = registrar
            .register_session("slack:D123:1773364194.179929", Some(&metadata))
            .await
            .unwrap_err();

        assert!(matches!(
            error,
            IronControlError::PrincipalDerivation(PrincipalDerivationError::MissingSlackUserId)
        ));
    }

    #[test]
    fn principal_write_creates_only_when_allowed() {
        let existing = Principal {
            id: "prn_existing".to_owned(),
            foreign_id: Some("slack-channel-t123-c123".to_owned()),
            name: "Slack Channel #general".to_owned(),
            labels: Default::default(),
            sandbox_observability_enabled: true,
        };

        assert_eq!(
            principal_write(Some(existing.clone()), false),
            PrincipalWrite::UseExisting(existing.clone())
        );
        assert_eq!(principal_write(None, false), PrincipalWrite::Reject);
        assert_eq!(
            principal_write(Some(existing), true),
            PrincipalWrite::Upsert
        );
        assert_eq!(principal_write(None, true), PrincipalWrite::Upsert);
    }

    #[test]
    fn session_slack_permission_preserves_existing_channel_grants() {
        let permission = |thread_key: &str, actor: Option<&str>, exists: bool| {
            let input = derive_principal(thread_key, actor, None)
                .expect("principal should be derivable")
                .to_principal_input();
            session_slack_permission(thread_key, &input, exists)
                .map(|permission| permission.channel_id)
        };

        let channel = "slack:T123:C123:1773364194.179929";
        let dm = "slack:T123:D123:1773364194.179929";
        assert_eq!(
            permission(channel, Some("U123"), false).as_deref(),
            Some("C123")
        );
        assert_eq!(
            permission(channel, Some("U123"), true),
            None,
            "operator edits to an existing channel's permission must survive"
        );
        assert_eq!(permission(dm, Some("U123"), false).as_deref(), Some("D123"));
        assert_eq!(permission(dm, Some("U123"), true).as_deref(), Some("D123"));
        assert_eq!(permission("linear:issue-1", None, false), None);
    }

    #[test]
    fn merge_labels_keeps_existing_labels_under_derived_ones() {
        let mut input = derive_principal("slack:T123:C123:ts", None, None)
            .expect("channel principal should be derivable")
            .to_principal_input();
        let existing = BTreeMap::from([
            ("managed-by".to_owned(), "operator".to_owned()),
            ("team".to_owned(), "finance".to_owned()),
        ]);

        merge_labels(&existing, &mut input);

        assert_eq!(
            input.labels,
            BTreeMap::from([
                ("managed-by".to_owned(), "centaur".to_owned()),
                ("team".to_owned(), "finance".to_owned()),
            ])
        );
    }

    #[test]
    fn requester_plan_skips_ineligible_requesters() {
        let slack_requester = json!({
            "slack_user_id": "U123",
            "slack_team_id": "T123",
            "slack_home_team_id": "T123"
        });
        for (thread_key, metadata) in [
            // The DM conversation principal already is the user's.
            ("slack:T123:D123:1773364194.179929", slack_requester.clone()),
            ("linear:issue-1", slack_requester),
            (
                "slack:T123:C123:1773364194.179929",
                json!({
                    "aad_object_id": "aad-user-1",
                    "user_id": "teams-user-1",
                    "slack_team_id": "T123",
                    "slack_home_team_id": "T123"
                }),
            ),
            (
                "slack:T_HOME:C123:1773364194.179929",
                json!({
                    "slack_user_id": "U123",
                    "slack_team_id": "T_EXTERNAL",
                    "slack_home_team_id": "T_HOME"
                }),
            ),
            (
                "slack:T123:C123:1773364194.179929",
                json!({"slack_user_id": "U123", "slack_team_id": "T123"}),
            ),
            (
                "console:9f1b7a3c-2d4e-4f6a-8b0c-1d2e3f4a5b6c",
                json!({"user_email": "ada@example.com"}),
            ),
            ("github:acme/widgets:12", json!({"user_name": "ada"})),
            (
                "linear:issue-1",
                json!({"user_id": "90210001", "user_name": "ada"}),
            ),
        ] {
            assert!(
                requester_plan(thread_key, &metadata).is_none(),
                "{thread_key} {metadata}"
            );
        }
    }

    #[test]
    fn requester_plan_fetches_console_requesters_on_any_thread() {
        let metadata = json!({
            "requester_principal_foreign_id": " console-user-ada-example-com-abc123 "
        });
        for thread_key in [
            "console:9f1b7a3c-2d4e-4f6a-8b0c-1d2e3f4a5b6c",
            "slack:T123:C123:1773364194.179929",
        ] {
            let Some(RequesterPlan::FetchExisting(foreign_id)) =
                requester_plan(thread_key, &metadata)
            else {
                panic!("expected a console requester fetch for {thread_key}");
            };
            assert_eq!(foreign_id, "console-user-ada-example-com-abc123");
        }
    }

    #[test]
    fn requester_plan_upserts_home_team_slack_channel_requesters() {
        let Some(RequesterPlan::UpsertDerived(principal)) = requester_plan(
            "slack:T123:C123:1773364194.179929",
            &json!({
                "slack_user_id": "U123",
                "slack_team_id": "T123",
                "slack_home_team_id": "T123",
                "slack_display_name": "Ada Lovelace"
            }),
        ) else {
            panic!("expected a Slack requester upsert");
        };
        assert_eq!(principal.foreign_id, "slack-user-t123-u123");
    }

    /// The Console database these registrar tests write through, or `None` to
    /// skip, matching `tests/in_process.rs`.
    async fn console_pool() -> Option<sqlx::PgPool> {
        let Ok(url) = std::env::var("CONSOLE_DB_TEST_DATABASE_URL") else {
            assert!(
                std::env::var_os("CI").is_none(),
                "CONSOLE_DB_TEST_DATABASE_URL must be set in CI"
            );
            eprintln!(
                "skipping: set CONSOLE_DB_TEST_DATABASE_URL to a database with Console's schema"
            );
            return None;
        };
        Some(
            sqlx::postgres::PgPoolOptions::new()
                .max_connections(2)
                .connect(&url)
                .await
                .expect("connect to the test database"),
        )
    }

    /// Fresh Slack ids and an epoch per test, so runs share one database.
    struct SlackFixture {
        team: String,
        channel: String,
        dm: String,
        user: String,
        epoch: String,
    }

    impl SlackFixture {
        fn new() -> Self {
            let mut bytes = [0; 5];
            getrandom::fill(&mut bytes).expect("operating system randomness");
            let unique = hex::encode_upper(bytes);
            Self {
                team: format!("T{unique}"),
                channel: format!("C{unique}"),
                dm: format!("D{unique}"),
                user: format!("U{unique}"),
                epoch: format!("test-epoch-{unique}"),
            }
        }

        fn channel_thread(&self) -> String {
            format!("slack:{}:{}:1.0", self.team, self.channel)
        }

        fn channel_foreign_id(&self) -> String {
            format!("slack-channel-{}-{}", self.team, self.channel).to_lowercase()
        }

        fn user_foreign_id(&self) -> String {
            format!("slack-user-{}-{}", self.team, self.user).to_lowercase()
        }

        fn channel_metadata(&self) -> Value {
            json!({"slack_team_id": self.team})
        }

        fn requester_metadata(&self) -> Value {
            json!({
                "slack_team_id": self.team,
                "slack_home_team_id": self.team,
                "slack_user_id": self.user
            })
        }

        async fn epoch_role(&self, client: &IronControlClient) -> String {
            client
                .upsert_role(&IdentityInput {
                    foreign_id: format!("{}-role", self.epoch),
                    name: format!("{} role", self.epoch),
                    labels: BTreeMap::from([(
                        SLACK_SEARCH_EPOCH_LABEL.to_owned(),
                        self.epoch.clone(),
                    )]),
                })
                .await
                .expect("create the epoch role")
                .id
        }
    }

    async fn principal_exists(pool: &sqlx::PgPool, foreign_id: &str) -> bool {
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM principals WHERE foreign_id = $1)")
            .bind(foreign_id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn principal_role_foreign_ids(pool: &sqlx::PgPool, foreign_id: &str) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT r.foreign_id FROM principal_roles pr \
             JOIN principals p ON p.id = pr.principal_id \
             JOIN roles r ON r.id = pr.role_id \
             WHERE p.foreign_id = $1 ORDER BY r.foreign_id",
        )
        .bind(foreign_id)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    /// `(upload, download, history)` on the principal's own permission rows.
    async fn slack_permissions(pool: &sqlx::PgPool, foreign_id: &str) -> Vec<(bool, bool, bool)> {
        sqlx::query_as(
            "SELECT s.upload_enabled, s.download_enabled, s.history_enabled \
             FROM slack_channel_permissions s JOIN principals p ON p.id = s.principal_id \
             WHERE p.foreign_id = $1",
        )
        .bind(foreign_id)
        .fetch_all(pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn slack_search_enrollment_blocks_new_and_unmarked_principals_before_upsert() {
        let Some(pool) = console_pool().await else {
            return;
        };
        let client = IronControlClient::new(pool.clone());

        // A principal Console has never seen, with auto-enroll off.
        let fixture = SlackFixture::new();
        let mut registrar = SessionRegistrar::new(client.clone());
        registrar.slack_search_epoch = Some(fixture.epoch.clone());
        let session = registrar
            .register_session(&fixture.channel_thread(), Some(&fixture.channel_metadata()))
            .await;
        assert!(matches!(
            session,
            Err(IronControlError::SlackSearchEnrollmentRequired)
        ));
        let requester = registrar
            .register_requester(
                &fixture.channel_thread(),
                Some(&fixture.requester_metadata()),
            )
            .await;
        assert!(matches!(
            requester,
            Err(IronControlError::SlackSearchEnrollmentRequired)
        ));
        assert!(!principal_exists(&pool, &fixture.channel_foreign_id()).await);
        assert!(!principal_exists(&pool, &fixture.user_foreign_id()).await);

        // Principals that exist without the epoch label stay refused whether
        // or not auto-enroll is on: they may hold the default role.
        for auto_enroll in [false, true] {
            let fixture = SlackFixture::new();
            for (foreign_id, kind) in [
                (fixture.channel_foreign_id(), "slack_channel"),
                (fixture.user_foreign_id(), "slack_dm"),
            ] {
                client
                    .upsert_principal(&PrincipalInput {
                        foreign_id,
                        name: "Unmarked".to_owned(),
                        labels: BTreeMap::from([("managed-by".to_owned(), "centaur".to_owned())]),
                        kind: Some(kind.to_owned()),
                        slack_user_id: None,
                        slack_channel_id: None,
                        slack_team_id: Some(fixture.team.clone()),
                        slack_email: None,
                    })
                    .await
                    .expect("create an unmarked principal");
            }
            let mut registrar = SessionRegistrar::new(client.clone());
            registrar.slack_search_epoch = Some(fixture.epoch.clone());
            registrar.slack_search_auto_enroll = auto_enroll;
            let session = registrar
                .register_session(&fixture.channel_thread(), Some(&fixture.channel_metadata()))
                .await;
            assert!(matches!(
                session,
                Err(IronControlError::SlackSearchEnrollmentRequired)
            ));
            let requester = registrar
                .register_requester(
                    &fixture.channel_thread(),
                    Some(&fixture.requester_metadata()),
                )
                .await;
            assert!(matches!(
                requester,
                Err(IronControlError::SlackSearchEnrollmentRequired)
            ));
            assert_eq!(
                principal_role_foreign_ids(&pool, &fixture.channel_foreign_id()).await,
                principal_role_foreign_ids(&pool, &fixture.user_foreign_id()).await,
            );
        }
    }

    /// With auto-enroll on, a new channel and requester are created already
    /// labelled with the epoch, on the epoch's isolated role only, and the
    /// channel's Slack permission grants upload but not download or history.
    #[tokio::test]
    async fn slack_search_auto_enroll_labels_new_principals_before_create() {
        let Some(pool) = console_pool().await else {
            return;
        };
        let client = IronControlClient::new(pool.clone());
        let fixture = SlackFixture::new();
        fixture.epoch_role(&client).await;
        let mut registrar = SessionRegistrar::new(client.clone());
        registrar.slack_search_epoch = Some(fixture.epoch.clone());
        registrar.slack_search_auto_enroll = true;

        let channel = registrar
            .register_session(&fixture.channel_thread(), Some(&fixture.channel_metadata()))
            .await
            .unwrap();
        let requester = registrar
            .register_requester(
                &fixture.channel_thread(),
                Some(&fixture.requester_metadata()),
            )
            .await
            .unwrap()
            .unwrap();

        for principal in [&channel, &requester] {
            assert_eq!(
                principal.labels.get(SLACK_SEARCH_EPOCH_LABEL),
                Some(&fixture.epoch)
            );
            assert!(!principal.sandbox_observability_enabled);
        }
        let role = format!("{}-role", fixture.epoch);
        assert_eq!(
            principal_role_foreign_ids(&pool, &fixture.channel_foreign_id()).await,
            vec![role.clone()]
        );
        assert_eq!(
            principal_role_foreign_ids(&pool, &fixture.user_foreign_id()).await,
            vec![role]
        );
        assert_eq!(
            slack_permissions(&pool, &fixture.channel_foreign_id()).await,
            vec![(true, false, false)]
        );
    }

    /// Registering a DM for an enrolled user never turns download or history
    /// back on, with or without the epoch configured.
    #[tokio::test]
    async fn slack_search_enrolled_dm_registration_never_restores_read_permissions() {
        let Some(pool) = console_pool().await else {
            return;
        };
        let client = IronControlClient::new(pool.clone());

        for enabled in [false, true] {
            let fixture = SlackFixture::new();
            fixture.epoch_role(&client).await;
            client
                .upsert_principal(&PrincipalInput {
                    foreign_id: fixture.user_foreign_id(),
                    name: "Enrolled".to_owned(),
                    labels: BTreeMap::from([(
                        SLACK_SEARCH_EPOCH_LABEL.to_owned(),
                        fixture.epoch.clone(),
                    )]),
                    kind: Some("slack_dm".to_owned()),
                    slack_user_id: Some(fixture.user.clone()),
                    slack_channel_id: None,
                    slack_team_id: Some(fixture.team.clone()),
                    slack_email: None,
                })
                .await
                .expect("create an enrolled DM user");

            let mut registrar = SessionRegistrar::new(client.clone());
            registrar.slack_search_epoch = enabled.then(|| fixture.epoch.clone());
            registrar
                .register_session(
                    &format!("slack:{}:{}:1.0", fixture.team, fixture.dm),
                    Some(&json!({"slack_team_id": fixture.team, "slack_user_id": fixture.user})),
                )
                .await
                .unwrap();
            assert_eq!(
                slack_permissions(&pool, &fixture.user_foreign_id()).await,
                vec![(true, false, false)]
            );
        }
    }

    #[test]
    fn slack_email_applies_only_to_user_principals_with_non_blank_email() {
        let mut user_input = derive_principal("slack:T123:D123:ts", Some("U123"), None)
            .expect("DM principal should be derivable")
            .to_principal_input();
        set_slack_email(&mut user_input, Some(" ada@example.com "));
        assert_eq!(user_input.slack_email.as_deref(), Some("ada@example.com"));

        let mut blank_input = derive_principal("slack:T123:D123:ts", Some("U123"), None)
            .expect("DM principal should be derivable")
            .to_principal_input();
        set_slack_email(&mut blank_input, Some("   "));
        assert_eq!(blank_input.slack_email, None);

        let mut channel_input = derive_principal("slack:T123:C123:ts", None, None)
            .expect("channel principal should be derivable")
            .to_principal_input();
        set_slack_email(&mut channel_input, Some("ada@example.com"));
        assert_eq!(channel_input.slack_email, None);
    }

    #[test]
    fn requester_plan_resolves_github_work_session_keys() {
        let metadata = json!({
            "user_id": "90210001",
            "user_name": "ada"
        });

        for thread_key in [
            "github:acme/widgets:12",
            "github-issue:acme/widgets:12",
            "github-manage:acme/widgets:12",
        ] {
            let Some(RequesterPlan::UpsertDerived(principal)) =
                requester_plan(thread_key, &metadata)
            else {
                panic!("expected a GitHub requester for {thread_key}");
            };
            assert_eq!(principal.foreign_id, "github-user-90210001");
        }
    }

    #[test]
    fn requester_team_eligibility_requires_matching_non_blank_teams() {
        for metadata in [
            json!({"slack_home_team_id": "T123"}),
            json!({"slack_team_id": "T123"}),
            json!({"slack_team_id": "", "slack_home_team_id": "T123"}),
            json!({"slack_team_id": "T123", "slack_home_team_id": "   "}),
            json!({"slack_team_id": "T_EXTERNAL", "slack_home_team_id": "T_HOME"}),
        ] {
            assert_eq!(eligible_slack_requester_team(&metadata), None);
        }

        assert_eq!(
            eligible_slack_requester_team(&json!({
                "slack_team_id": " T123 ",
                "slack_home_team_id": "T123"
            })),
            Some("T123")
        );
    }

    #[test]
    fn slack_permission_for_thread_skips_dm_channel_fallback_without_user() {
        assert_eq!(
            slack_permission_for_thread("slack:D123:ts", Some("D123"), None),
            None
        );
    }

    /// A client whose pool never connects: for paths that fail before any
    /// Console call.
    fn unconnected_client() -> IronControlClient {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .expect("a lazy pool never connects");
        IronControlClient::new(pool)
    }
}
