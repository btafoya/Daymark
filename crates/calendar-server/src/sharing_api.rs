//! Public shares (ADR-004), anonymous feeds and inbound subscriptions
//! (docs/PRD.md section 5; checklist stage 14). Share tokens are shown once
//! and stored hashed; feeds withhold PRIVATE/CONFIDENTIAL events and
//! attendee contact data.

use crate::{AppError, AppState, require_capability, require_csrf, resolve_auth};
use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
    response::IntoResponse,
    routing::{delete, get, post},
};
use calendar_caldav::ExportRow;
use calendar_core::CalendarCapability;
use calendar_db::{self as db, DbError};
use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

// ============ share management ============

#[derive(serde::Deserialize, utoipa::ToSchema)]
struct ShareBody {
    allows_caldav: Option<bool>,
    expires_at: Option<DateTime<Utc>>,
    /// Share one event instead of the whole calendar (web view and .ics only).
    event_id: Option<Uuid>,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct ShareCreatedView {
    id: Uuid,
    /// Shown exactly once; only its sha256 is stored.
    token: String,
    allows_caldav: bool,
    expires_at: Option<DateTime<Utc>>,
    /// CalDAV collection path when `allows_caldav`: sign in with the token as
    /// the username and any password.
    caldav_path: Option<String>,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct ShareView {
    id: Uuid,
    event_id: Option<Uuid>,
    allows_caldav: bool,
    expires_at: Option<DateTime<Utc>>,
    created_at: chrono::DateTime<Utc>,
}

#[utoipa::path(
    post,
    path = "/api/calendars/{id}/shares",
    params(("id" = Uuid, Path, description = "calendar id")),
    request_body = ShareBody,
    responses(
        (status = 201, description = "created; token shown once", body = ShareCreatedView),
        (status = 403, description = "not owner"),
        (status = 404, description = "absent"),
    )
)]
async fn create_share(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
    Path(calendar_id): Path<Uuid>,
    Json(body): Json<ShareBody>,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    require_csrf(&auth, &headers)?;
    let calendar =
        require_capability(&pool, calendar_id, auth.user.id, CalendarCapability::Owner).await?;
    let allows_caldav = body.allows_caldav.unwrap_or(false);
    let event_id = match body.event_id {
        None => None,
        Some(id) => {
            let (event, _) = db::get_event(&pool, id).await?;
            if event.calendar_id != calendar_id {
                return Err(AppError::NotFound);
            }
            if !matches!(event.class.as_deref(), None | Some("PUBLIC")) {
                return Err(AppError::bad_request(
                    "private and confidential events cannot be shared by link",
                ));
            }
            if allows_caldav {
                return Err(AppError::bad_request("event links have no CalDAV access"));
            }
            // An occurrence override shares its whole series.
            Some(event.master_event_id.unwrap_or(event.id))
        }
    };
    let token = calendar_auth::generate_secret();
    let share = db::sharing::create_share(
        &pool,
        calendar_id,
        event_id,
        &calendar_auth::sha256(token.as_bytes()),
        allows_caldav,
        auth.user.id,
        body.expires_at,
    )
    .await?;
    Ok((
        axum::http::StatusCode::CREATED,
        Json(ShareCreatedView {
            id: share.id,
            token, // shown exactly once; only its sha256 is stored
            allows_caldav: share.allows_caldav,
            expires_at: share.expires_at,
            caldav_path: share
                .allows_caldav
                .then(|| format!("/calendars/{}/{}/", auth.user.username, calendar.slug)),
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/calendars/{id}/shares",
    params(("id" = Uuid, Path, description = "calendar id")),
    responses(
        (status = 200, description = "shares (no tokens)", body = Vec<ShareView>),
        (status = 403, description = "not owner"),
    )
)]
async fn list_shares(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
    Path(calendar_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    require_capability(&pool, calendar_id, auth.user.id, CalendarCapability::Owner).await?;
    let rows = db::sharing::list_shares_for_calendar(&pool, calendar_id).await?;
    Ok(Json(
        rows.iter()
            .map(|s| ShareView {
                id: s.id,
                event_id: s.event_id,
                allows_caldav: s.allows_caldav,
                expires_at: s.expires_at,
                created_at: s.created_at,
            })
            .collect::<Vec<_>>(),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/calendars/{id}/shares/{share_id}",
    params(
        ("id" = Uuid, Path, description = "calendar id"),
        ("share_id" = Uuid, Path, description = "share id"),
    ),
    responses(
        (status = 200, description = "revoked", body = crate::OkView),
        (status = 403, description = "not owner"),
    )
)]
async fn revoke_share(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
    Path((calendar_id, share_id)): Path<(Uuid, Uuid)>,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    require_csrf(&auth, &headers)?;
    require_capability(&pool, calendar_id, auth.user.id, CalendarCapability::Owner).await?;
    db::sharing::revoke_share(&pool, calendar_id, share_id).await?;
    Ok(Json(json!({"ok": true})))
}

// ============ subscriptions ============

#[derive(serde::Deserialize, utoipa::ToSchema)]
struct SubscribeBody {
    /// The token, or the whole share link.
    share_token: String,
    color: Option<String>,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct SubscribedView {
    id: Uuid,
    share_id: Uuid,
}

#[derive(serde::Serialize, utoipa::ToSchema)]
struct SubscriptionView {
    id: Uuid,
    calendar_name: String,
    calendar_slug: String,
    color: Option<String>,
    allows_caldav: bool,
    /// false once the share or calendar is revoked/expired.
    live: bool,
}

/// Accepts a bare token or a `…/share/{token}[/calendar.ics]` link.
fn token_from(input: &str) -> &str {
    let input = input.trim();
    match input.split_once("/share/") {
        Some((_, rest)) => rest.split(['/', '?', '#']).next().unwrap_or_default(),
        None => input,
    }
}

#[utoipa::path(
    post,
    path = "/api/subscriptions",
    request_body = SubscribeBody,
    responses(
        (status = 201, description = "subscribed", body = SubscribedView),
        (status = 404, description = "unknown or dead share token"),
    )
)]
async fn subscribe(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SubscribeBody>,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    require_csrf(&auth, &headers)?;
    let share = db::sharing::find_live_share(
        &pool,
        &calendar_auth::sha256(token_from(&body.share_token).as_bytes()),
    )
    .await
    .map_err(|_| AppError::NotFound)?;
    if share.event_id.is_some() {
        return Err(AppError::bad_request("event links cannot be subscribed"));
    }
    let row = db::sharing::create_subscription(&pool, auth.user.id, share.id, body.color).await?;
    Ok((
        axum::http::StatusCode::CREATED,
        Json(SubscribedView {
            id: row.id,
            share_id: share.id,
        }),
    ))
}

#[utoipa::path(
    get,
    path = "/api/subscriptions",
    responses(
        (status = 200, description = "the caller's subscriptions", body = Vec<SubscriptionView>),
    )
)]
async fn list_subscriptions(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    let views = db::sharing::list_subscriptions(&pool, auth.user.id).await?;
    Ok(Json(
        views
            .iter()
            .map(|v| SubscriptionView {
                id: v.id,
                calendar_name: v.calendar_name.clone(),
                calendar_slug: v.calendar_slug.clone(),
                color: v.color.clone(),
                allows_caldav: v.allows_caldav,
                live: v.live,
            })
            .collect::<Vec<_>>(),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/subscriptions/{id}",
    params(("id" = Uuid, Path, description = "subscription id")),
    responses((status = 200, description = "removed", body = crate::OkView))
)]
async fn unsubscribe(
    State(AppState { pool, .. }): State<AppState>,
    headers: HeaderMap,
    Path(subscription_id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    let auth = resolve_auth(&pool, &headers).await?;
    require_csrf(&auth, &headers)?;
    db::sharing::delete_subscription(&pool, auth.user.id, subscription_id).await?;
    Ok(Json(json!({"ok": true})))
}

// ============ anonymous feed (no auth; share token is the capability) ============

/// RFC 5545 3.1 line folding: max 75 octets per line, continuations after a
/// single space. Char-boundary safe (never splits a UTF-8 sequence).
fn fold_ics_line(line: &str) -> String {
    if line.len() <= 75 {
        return format!("{line}\r\n");
    }
    let mut out = String::with_capacity(line.len() + 16);
    let mut width = 0usize;
    for ch in line.chars() {
        if width + ch.len_utf8() > 75 {
            out.push_str("\r\n ");
            width = 1;
        }
        out.push(ch);
        width += ch.len_utf8();
    }
    out.push_str("\r\n");
    out
}

/// RFC 5545 3.3.11 TEXT escaping.
fn escape_ics_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            other => out.push(other),
        }
    }
    out
}

fn ics_prop(name: &str, value: &str) -> String {
    fold_ics_line(&format!("{name}:{}", escape_ics_text(value)))
}

/// DTSTART/DUE as a UTC instant (or bare wall clock when floating — the wall
/// time is stored as if UTC), or a VALUE=DATE form. The stored TZID is not
/// emitted: a UTC rendering is a correct instant for any zone.
fn moment_prop(
    name: &str,
    at: Option<DateTime<Utc>>,
    date: Option<chrono::NaiveDate>,
    floating: bool,
) -> String {
    if let Some(at) = at {
        let value = if floating {
            at.format("%Y%m%dT%H%M%S")
        } else {
            at.format("%Y%m%dT%H%M%SZ")
        };
        fold_ics_line(&format!("{name}:{value}"))
    } else if let Some(date) = date {
        fold_ics_line(&format!("{name};VALUE=DATE:{}", date.format("%Y%m%d")))
    } else {
        String::new()
    }
}

/// Minimal public-feed VTODO (docs/TASKS_JOURNALS_DESIGN.md section 6):
/// no extra_props, attendees or alarms — extras can carry private data.
/// TODO: swap to the shared calendar_caldav renderer (todos_to_ics) when it
/// lands; this inline version only covers the public-feed property set.
fn vtodo_text(task: &db::tasks::TaskRow) -> String {
    let mut out = String::from("BEGIN:VTODO\r\n");
    out.push_str(&ics_prop("UID", &task.uid));
    out.push_str(&format!(
        "DTSTAMP:{}\r\n",
        task.updated_at.format("%Y%m%dT%H%M%SZ")
    ));
    out.push_str(&ics_prop("SUMMARY", &task.summary));
    if let Some(status) = &task.status {
        out.push_str(&ics_prop("STATUS", status));
    }
    out.push_str(&moment_prop(
        "DTSTART",
        task.starts_at,
        task.start_date,
        task.floating,
    ));
    out.push_str(&moment_prop(
        "DUE",
        task.due_at,
        task.due_date,
        task.floating,
    ));
    out.push_str("END:VTODO\r\n");
    out
}

/// Minimal public-feed VJOURNAL: same privacy rule, undated journals ride
/// along with no DTSTART at all.
fn vjournal_text(journal: &db::journals::JournalRow) -> String {
    let mut out = String::from("BEGIN:VJOURNAL\r\n");
    out.push_str(&ics_prop("UID", &journal.uid));
    out.push_str(&format!(
        "DTSTAMP:{}\r\n",
        journal.updated_at.format("%Y%m%dT%H%M%SZ")
    ));
    out.push_str(&ics_prop("SUMMARY", &journal.summary));
    if let Some(status) = &journal.status {
        out.push_str(&ics_prop("STATUS", status));
    }
    out.push_str(&moment_prop(
        "DTSTART",
        journal.starts_at,
        journal.start_date,
        journal.floating,
    ));
    out.push_str("END:VJOURNAL\r\n");
    out
}

/// GET /share/{token}/calendar.ics — public read-only feed. Attendee contact
/// data and PRIVATE/CONFIDENTIAL events are withheld (privacy rules); PUBLIC
/// (or unclassified) tasks and journals are appended as minimal VTODO /
/// VJOURNAL components without extra_props, attendees or alarms.
/// Whole-calendar ICS. `for_public` = the anonymous share feed (private
/// classes withheld, no attendee PII); otherwise the authenticated export
/// with attendees and every event.
pub(crate) async fn build_calendar_ics(
    pool: &PgPool,
    calendar_id: Uuid,
    for_public: bool,
    event_id: Option<Uuid>,
) -> Result<String, DbError> {
    let (rows, tasks, journals) = if for_public {
        (
            db::sharing::list_public_events(pool, calendar_id).await,
            db::sharing::list_public_tasks(pool, calendar_id).await,
            db::sharing::list_public_journals(pool, calendar_id).await,
        )
    } else {
        (
            db::sharing::list_export_events(pool, calendar_id).await,
            db::sharing::list_export_tasks(pool, calendar_id).await,
            db::sharing::list_export_journals(pool, calendar_id).await,
        )
    };
    let (mut rows, mut tasks, mut journals) = match (rows, tasks, journals) {
        (Ok(r), Ok(t), Ok(j)) => (r, t, j),
        _ => return Err(DbError::Conflict("calendar feed query failed".into())),
    };
    if let Some(id) = event_id {
        rows.retain(|r| r.id == id || r.master_event_id == Some(id));
        tasks.clear();
        journals.clear();
    }
    // Client-supplied VTIMEZONEs ride along so TZID-qualified events stay
    // interpretable (ADR-012).
    let zones = db::timezones::list_for_calendar(pool, calendar_id)
        .await
        .unwrap_or_default();
    let mut exports: Vec<ExportRow> = Vec::new();
    for event in rows {
        // No attendee PII in public feeds.
        let attendees = if for_public {
            vec![]
        } else {
            db::list_attendees(pool, event.id).await.unwrap_or_default()
        };
        let alarms = db::alarms::list_alarms(pool, event.id)
            .await
            .unwrap_or_default();
        let location = db::location_for_event(pool, &event).await;
        exports.push(ExportRow {
            attendees,
            event,
            alarms,
            location,
            vtimezones: zones.clone(),
        });
    }
    let mut ics = calendar_caldav::events_to_ics(&exports);
    let extras: String = tasks
        .iter()
        .map(vtodo_text)
        .chain(journals.iter().map(vjournal_text))
        .collect();
    if !extras.is_empty()
        && let Some(pos) = ics.rfind("END:VCALENDAR")
    {
        ics.insert_str(pos, &extras);
    }
    Ok(ics)
}

pub(crate) async fn public_feed(
    State(AppState { pool, .. }): State<AppState>,
    Path(token): Path<String>,
) -> axum::response::Response {
    let Some((share, _)) = live_share(&pool, &token).await else {
        return (axum::http::StatusCode::NOT_FOUND, "not found").into_response();
    };
    match build_calendar_ics(&pool, share.calendar_id, true, share.event_id).await {
        Ok(ics) => (
            axum::http::StatusCode::OK,
            [(
                axum::http::header::CONTENT_TYPE,
                "text/calendar; charset=utf-8",
            )],
            ics,
        )
            .into_response(),
        Err(_) => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "feed failed").into_response(),
    }
}

/// A usable share token and its calendar (a deleted calendar ends the share).
async fn live_share(
    pool: &PgPool,
    token: &str,
) -> Option<(db::sharing::ShareRow, db::CalendarRow)> {
    let share = db::sharing::find_live_share(pool, &calendar_auth::sha256(token.as_bytes()))
        .await
        .ok()?;
    let calendar = db::get_calendar(pool, share.calendar_id).await.ok()?;
    Some((share, calendar))
}

// ============ anonymous web view ============

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Human-readable time of one occurrence, in the event's own timezone.
fn when_text(occurrence: &serde_json::Value, event: &serde_json::Value) -> String {
    let instant = |v: &serde_json::Value| {
        v.as_str()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc))
    };
    let date = |v: &serde_json::Value| v.as_str().and_then(|s| s.parse::<chrono::NaiveDate>().ok());
    const DAY: &str = "%a %e %b %Y";
    if let Some(first) = date(&occurrence["date"]) {
        // end_date is exclusive (RFC 5545).
        let days = match (date(&event["start_date"]), date(&event["end_date"])) {
            (Some(s), Some(e)) => (e - s).num_days().max(1),
            _ => 1,
        };
        let last = first + chrono::Duration::days(days - 1);
        return if last == first {
            first.format(DAY).to_string()
        } else {
            format!("{} to {}", first.format(DAY), last.format(DAY))
        };
    }
    let Some(start) = instant(&occurrence["at"]) else {
        return String::new();
    };
    let zone: chrono_tz::Tz = event["tzid"]
        .as_str()
        .and_then(|z| z.parse().ok())
        .unwrap_or(chrono_tz::UTC);
    let local = start.with_timezone(&zone);
    let mut out = local.format("%a %e %b %Y, %H:%M").to_string();
    if let (Some(s), Some(e)) = (instant(&event["starts_at"]), instant(&event["ends_at"])) {
        let end = (start + (e - s)).with_timezone(&zone);
        let format = if end.date_naive() == local.date_naive() {
            "%H:%M"
        } else {
            "%a %e %b %Y, %H:%M"
        };
        out.push_str(&format!(" to {}", end.format(format)));
    }
    format!("{out} {}", local.format("%Z"))
}

fn view_html(title: &str, token: &str, mut items: Vec<serde_json::Value>) -> String {
    // An overridden occurrence may have moved; show where it is now.
    for item in &mut items {
        if item["is_exception"] == true {
            let event = item["event"].clone();
            if item["occurrence"]["kind"] == "all_day" {
                item["occurrence"]["date"] = event["start_date"].clone();
            } else {
                item["occurrence"]["at"] = event["starts_at"].clone();
            }
        }
    }
    let key = |item: &serde_json::Value| {
        let o = &item["occurrence"];
        o["at"]
            .as_str()
            .or(o["date"].as_str())
            .unwrap_or_default()
            .to_string()
    };
    items.sort_by_key(key);
    let mut list = String::new();
    for item in items.iter().take(500) {
        let event = &item["event"];
        list.push_str(&format!(
            "<li><h2>{}</h2><p>{}</p>",
            escape_html(event["summary"].as_str().unwrap_or("(untitled)")),
            escape_html(&when_text(&item["occurrence"], event)),
        ));
        let place: Vec<&str> = ["display_name", "formatted_address"]
            .iter()
            .filter_map(|k| event["location"][*k].as_str())
            .collect();
        if !place.is_empty() {
            list.push_str(&format!("<p>{}</p>", escape_html(&place.join(", "))));
        }
        if let Some(text) = event["description_text"].as_str() {
            list.push_str(&format!("<p class=\"d\">{}</p>", escape_html(text)));
        }
        list.push_str("</li>");
    }
    if list.is_empty() {
        list.push_str("<li>No upcoming events.</li>");
    }
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title}</title><style>:root{{color-scheme:light dark}}\
         body{{font-family:system-ui,sans-serif;max-width:40rem;margin:2rem auto;padding:0 1rem}}\
         ul{{list-style:none;padding:0}}li{{border-top:1px solid #8884;padding:.5rem 0}}\
         h2{{font-size:1.1rem;margin:0}}p{{margin:.25rem 0}}.d{{white-space:pre-wrap}}</style>\
         </head><body><h1>{title}</h1>\
         <p><a href=\"/share/{token}/calendar.ics\">Subscribe (.ics)</a></p>\
         <ul>{list}</ul></body></html>",
        title = escape_html(title),
        token = escape_html(token),
    )
}

/// GET /share/{token} — read-only web view (docs/PRD.md section 5). Same
/// privacy rule as the feed.
async fn public_view(
    State(AppState { pool, .. }): State<AppState>,
    Path(token): Path<String>,
) -> axum::response::Response {
    use axum::http::{StatusCode, header};
    let Some((share, calendar)) = live_share(&pool, &token).await else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let now = Utc::now();
    let day = chrono::Duration::days(1);
    let occurrences = |from, to| {
        crate::events_api::public_occurrences(&pool, calendar.id, share.event_id, from, to)
    };
    let mut found = occurrences(now - day, now + day * 365).await;
    // A single-event link must still show an event outside that window.
    if share.event_id.is_some() && matches!(&found, Ok(list) if list.is_empty()) {
        found = occurrences(now - day * 3650, now + day * 1825).await;
    }
    let Ok(found) = found else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "view failed").into_response();
    };
    let items = found
        .into_iter()
        .filter_map(|o| serde_json::to_value(o).ok())
        .collect();
    let title = if share.event_id.is_some() {
        "Shared event"
    } else {
        calendar.name.as_str()
    };
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; style-src 'unsafe-inline'",
            ),
            // The token is in the URL.
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        view_html(title, &token, items),
    )
        .into_response()
}

// ============ router ============

pub fn router() -> axum::Router<crate::AppState> {
    axum::Router::new()
        .route(
            "/api/calendars/{id}/shares",
            post(create_share).get(list_shares),
        )
        .route(
            "/api/calendars/{id}/shares/{share_id}",
            delete(revoke_share),
        )
        .route(
            "/api/subscriptions",
            post(subscribe).get(list_subscriptions),
        )
        .route("/api/subscriptions/{id}", delete(unsubscribe))
        .route("/share/{token}", get(public_view))
        .route("/share/{token}/calendar.ics", get(public_feed))
}

/// OpenAPI for the sharing module; merged into the served document in `main.rs`.
/// The anonymous `/share/{token}/calendar.ics` feed is a CalDAV-adjacent
/// protocol route, not part of the JSON API document.
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        create_share,
        list_shares,
        revoke_share,
        subscribe,
        list_subscriptions,
        unsubscribe
    ),
    components(schemas(
        ShareBody,
        ShareCreatedView,
        ShareView,
        SubscribeBody,
        SubscribedView,
        SubscriptionView,
        crate::OkView,
    ))
)]
pub(crate) struct SharingApi;

#[cfg(test)]
mod feed_tests {
    use super::*;

    #[test]
    fn text_values_are_escaped() {
        // ICS injection: user text must not introduce properties or newlines.
        assert_eq!(escape_ics_text("a;b,c\nd\\e"), "a\\;b\\,c\\nd\\\\e");
    }

    #[test]
    fn long_lines_fold_at_75_octets() {
        let folded = fold_ics_line(&format!("SUMMARY:{}", "x".repeat(120)));
        for line in folded.split("\r\n") {
            assert!(line.len() <= 75, "unfolded line too long: {}", line.len());
        }
        assert!(folded.contains("\r\n "));
        // Multibyte text never splits mid-character.
        let wide = fold_ics_line(&format!("SUMMARY:{}", "é".repeat(60)));
        assert!(wide.contains("éé"));
    }

    #[test]
    fn moments_render_utc_date_or_floating() {
        let at = chrono::DateTime::from_timestamp(1_789_000_000, 0).unwrap();
        assert_eq!(
            moment_prop("DUE", Some(at), None, false),
            format!("DUE:{}\r\n", at.format("%Y%m%dT%H%M%SZ"))
        );
        assert_eq!(
            moment_prop("DUE", Some(at), None, true),
            format!("DUE:{}\r\n", at.format("%Y%m%dT%H%M%S"))
        );
        let day = chrono::NaiveDate::from_ymd_opt(2026, 9, 20).unwrap();
        assert_eq!(
            moment_prop("DUE", None, Some(day), false),
            "DUE;VALUE=DATE:20260920\r\n"
        );
        assert_eq!(moment_prop("DUE", None, None, false), "");
    }
}
