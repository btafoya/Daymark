-- Index review against the application's actual predicates.

-- Inbound iMIP matches a reply by UID alone.
CREATE INDEX events_uid_idx ON events(uid) WHERE deleted_at IS NULL AND origin_id IS NULL;
CREATE INDEX tasks_uid_idx ON tasks(uid) WHERE deleted_at IS NULL AND origin_id IS NULL;

CREATE INDEX webhook_deliveries_webhook_idx ON webhook_deliveries(webhook_id, created_at DESC);

CREATE INDEX schedule_messages_task_idx ON schedule_messages(task_id) WHERE task_id IS NOT NULL;
CREATE INDEX schedule_messages_pending_idx ON schedule_messages(created_at)
    WHERE direction = 'outbound' AND status = 'pending';
DROP INDEX schedule_messages_inbound_idx;

-- Orphan location sweep, and the FK check each deleted location triggers.
CREATE INDEX events_location_idx ON events(location_id) WHERE location_id IS NOT NULL;

-- The retention purge filters on deleted_at alone.
CREATE INDEX events_deleted_idx ON events(deleted_at) WHERE deleted_at IS NOT NULL;
DROP INDEX events_calendar_deleted_idx;

DROP INDEX events_calendar_uid_idx;      -- prefix of events_uid_occurrence_idx
DROP INDEX address_books_owner_idx;      -- prefix of UNIQUE (owner_user_id, slug)
DROP INDEX events_categories_idx;        -- queries use = ANY(), which GIN cannot serve
DROP INDEX tasks_categories_idx;
DROP INDEX journals_categories_idx;
DROP INDEX contacts_search_idx;          -- contact search uses ILIKE

-- Alarm scan: evaluate an alarm only when it can next fire instead of loading
-- every alarm each minute. '-infinity' = evaluate now; 'infinity' = claimed by
-- a running scan (still due, so a crash loses nothing). Triggers reset it, so
-- no write path has to remember to.
ALTER TABLE event_alarms ADD COLUMN next_scan_at timestamptz NOT NULL DEFAULT '-infinity';
ALTER TABLE task_alarms ADD COLUMN next_scan_at timestamptz NOT NULL DEFAULT '-infinity';
CREATE INDEX event_alarms_scan_idx ON event_alarms(next_scan_at);
CREATE INDEX task_alarms_scan_idx ON task_alarms(next_scan_at);

-- An override changes which occurrences its master fires, so both reset.
CREATE FUNCTION reset_event_alarm_scan() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    changed events := COALESCE(NEW, OLD);
BEGIN
    UPDATE event_alarms SET next_scan_at = '-infinity'
    WHERE event_id IN (changed.id, changed.master_event_id);
    RETURN NULL;
END $$;
CREATE TRIGGER events_reset_alarm_scan AFTER INSERT OR UPDATE OR DELETE ON events
    FOR EACH ROW EXECUTE FUNCTION reset_event_alarm_scan();

CREATE FUNCTION reset_task_alarm_scan() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    changed tasks := COALESCE(NEW, OLD);
BEGIN
    UPDATE task_alarms SET next_scan_at = '-infinity'
    WHERE task_id IN (changed.id, changed.master_task_id);
    RETURN NULL;
END $$;
CREATE TRIGGER tasks_reset_alarm_scan AFTER INSERT OR UPDATE OR DELETE ON tasks
    FOR EACH ROW EXECUTE FUNCTION reset_task_alarm_scan();

CREATE FUNCTION reset_timezone_alarm_scan() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE event_alarms a SET next_scan_at = '-infinity'
    FROM events e WHERE e.id = a.event_id AND e.calendar_id = NEW.calendar_id;
    UPDATE task_alarms a SET next_scan_at = '-infinity'
    FROM tasks t WHERE t.id = a.task_id AND t.calendar_id = NEW.calendar_id;
    RETURN NULL;
END $$;
-- Only a changed definition matters: every ICS PUT re-upserts its VTIMEZONE.
CREATE TRIGGER timezones_reset_alarm_scan_insert AFTER INSERT ON timezones
    FOR EACH ROW EXECUTE FUNCTION reset_timezone_alarm_scan();
CREATE TRIGGER timezones_reset_alarm_scan_update AFTER UPDATE ON timezones
    FOR EACH ROW WHEN (OLD.rules IS DISTINCT FROM NEW.rules)
    EXECUTE FUNCTION reset_timezone_alarm_scan();
