CREATE TABLE auth_sessions(id TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,token_hash TEXT NOT NULL UNIQUE,expires_at TEXT NOT NULL,created_at TEXT NOT NULL);
CREATE INDEX idx_sessions_expiry ON auth_sessions(expires_at);
CREATE TABLE event_audit_events(id TEXT PRIMARY KEY,event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,action TEXT NOT NULL,details_json TEXT NOT NULL DEFAULT '{}',created_at TEXT NOT NULL);
CREATE INDEX idx_event_audit ON event_audit_events(event_id,created_at DESC);
CREATE TRIGGER checkin_requires_confirmed_guest BEFORE INSERT ON checkins BEGIN SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM rsvp_responses WHERE guest_id=NEW.guest_id AND event_id=NEW.event_id AND response='confirmed') THEN RAISE(ABORT,'guest_not_confirmed') END; END;
CREATE TRIGGER checkin_event_guest_match BEFORE INSERT ON checkins BEGIN SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM guests WHERE id=NEW.guest_id AND event_id=NEW.event_id) THEN RAISE(ABORT,'guest_event_mismatch') END; END;
CREATE TRIGGER assignment_capacity BEFORE INSERT ON table_assignments BEGIN SELECT CASE WHEN (SELECT COUNT(*) FROM table_assignments WHERE table_id=NEW.table_id)>=(SELECT capacity FROM event_tables WHERE id=NEW.table_id) THEN RAISE(ABORT,'table_full') END; END;
