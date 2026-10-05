package migrations_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/samiol29/vector/internal/store/migrations"
)

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "vector.db") + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1) // keeps PRAGMAs and the single in-test writer on one connection
	return db
}

func migrated(t *testing.T) *sql.DB {
	t.Helper()
	db := openDB(t)
	if _, err := migrations.Apply(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	return db
}

// The tables §8 defines, in alphabetical order.
var specTables = []string{"access_tokens", "apns_registrations", "audit_log", "auth_challenges", "check_definitions", "check_runs", "daemon_runs",
	"device_keys", "devices", "events", "git_states", "live_activities", "notifications", "pairing_codes", "permission_decisions",
	"permission_mode_observations", "permission_requests", "projects", "raw_hook_events", "repositories", "schema_meta", "sessions", "subagents"}

func TestApplyCreatesTheSpecSchemaOnAnEmptyDatabase(t *testing.T) {
	db := openDB(t)
	applied, err := migrations.Apply(context.Background(), db)
	if err != nil || !reflect.DeepEqual(applied, []int{1}) {
		t.Fatalf("applied=%v err=%v", applied, err)
	}
	got, err := migrations.TableNames(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, specTables) {
		t.Fatalf("tables\n got %v\nwant %v", got, specTables)
	}
	if v, _ := migrations.Version(context.Background(), db); v != 1 || migrations.Latest() != 1 {
		t.Fatalf("version %d latest %d", v, migrations.Latest())
	}
	var jm string
	_ = db.QueryRow(`PRAGMA journal_mode`).Scan(&jm)
	if jm != "wal" {
		t.Fatalf("journal_mode=%s", jm)
	}
}

func TestApplyIsIdempotent(t *testing.T) {
	db := migrated(t)
	applied, err := migrations.Apply(context.Background(), db)
	if err != nil || len(applied) != 0 {
		t.Fatalf("second apply: %v %v", applied, err)
	}
}

func TestDatabaseNewerThanBinaryIsRefused(t *testing.T) {
	db := migrated(t)
	if _, err := db.Exec(`UPDATE schema_meta SET value='99' WHERE key='schema_version'`); err != nil {
		t.Fatal(err)
	}
	if _, err := migrations.Apply(context.Background(), db); !errors.Is(err, migrations.ErrDatabaseNewer) {
		t.Fatalf("got %v", err)
	}
}

func TestEditedMigrationIsDetected(t *testing.T) {
	db := migrated(t)
	if _, err := db.Exec(`UPDATE schema_meta SET value='deadbeef' WHERE key='migration_0001_sha256'`); err != nil {
		t.Fatal(err)
	}
	if _, err := migrations.Apply(context.Background(), db); !errors.Is(err, migrations.ErrChecksumMismatch) {
		t.Fatalf("got %v", err)
	}
}

func exec(t *testing.T, db *sql.DB, q string, args ...any) error {
	t.Helper()
	_, err := db.Exec(q, args...)
	return err
}

func mustExec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if err := exec(t, db, q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func TestConstraintsFromTheSpecAreEnforced(t *testing.T) {
	db := migrated(t)
	now := int64(1759650000000)
	mustExec(t, db, `INSERT INTO sessions(id,claude_session_id,status,started_at,last_event_at) VALUES('S1','c1','idle',?,?)`, now, now)

	reject := map[string]func() error{
		"session status outside the enum": func() error {
			return exec(t, db, `INSERT INTO sessions(id,claude_session_id,status,started_at,last_event_at) VALUES('S2','c2','napping',?,?)`, now, now)
		},
		"duplicate claude_session_id": func() error {
			return exec(t, db, `INSERT INTO sessions(id,claude_session_id,status,started_at,last_event_at) VALUES('S3','c1','idle',?,?)`, now, now)
		},
		"permission mode outside the enum": func() error {
			return exec(t, db, `UPDATE sessions SET permission_mode='yolo' WHERE id='S1'`)
		},
		"event with invalid JSON data": func() error {
			return exec(t, db, `INSERT INTO events(id,schema,type,severity,occurred_at,received_at,source_kind,source_name,data) VALUES('E1','vector.event/1','x','info',?,?,'daemon','d','{oops')`, now, now)
		},
		"event severity outside the enum": func() error {
			return exec(t, db, `INSERT INTO events(id,schema,type,severity,occurred_at,received_at,source_kind,source_name,data) VALUES('E2','vector.event/1','x','loud',?,?,'daemon','d','{}')`, now, now)
		},
		"permission request with unknown session (FK)": func() error {
			return exec(t, db, `INSERT INTO permission_requests(id,session_id,tool_name,input_summary,input_hash,state,hold_seconds,requested_at,expires_at) VALUES('P1','NOPE','Bash','{}','h','pending',60,?,?)`, now, now)
		},
		"permission state 'decided' (renamed to delivered in rev 3)": func() error {
			return exec(t, db, `INSERT INTO permission_requests(id,session_id,tool_name,input_summary,input_hash,state,hold_seconds,requested_at,expires_at) VALUES('P2','S1','Bash','{}','h','decided',60,?,?)`, now, now)
		},
		"release reason native_shown (replaced by native_answered)": func() error {
			return exec(t, db, `INSERT INTO permission_requests(id,session_id,tool_name,input_summary,input_hash,state,release_reason,hold_seconds,requested_at,expires_at) VALUES('P3','S1','Bash','{}','h','released','native_shown',60,?,?)`, now, now)
		},
		"device platform web (reserved)": func() error {
			return exec(t, db, `INSERT INTO devices(id,name,platform,scopes,push_key_ref,paired_at) VALUES('D1','x','web','[]','k',?)`, now)
		},
		"audit detail that is not JSON": func() error {
			return exec(t, db, `INSERT INTO audit_log(id,at,actor_kind,action,result,detail) VALUES('A1',?,'cli','x','ok','nope')`, now)
		},
		"project approval_policy outside the enum": func() error {
			return exec(t, db, `INSERT INTO projects(id,name,path,approval_policy,created_at,updated_at) VALUES('PR1','n','/p','sometimes',?,?)`, now, now)
		},
	}
	for name, f := range reject {
		if err := f(); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}

	// And the happy paths the spec relies on.
	mustExec(t, db, `INSERT INTO permission_requests(id,session_id,tool_name,input_summary,input_hash,state,hold_seconds,requested_at,expires_at) VALUES('P9','S1','Bash','{"command":"ls"}','sha256:abc','pending',60,?,?)`, now, now+60000)
	mustExec(t, db, `UPDATE permission_requests SET state='delivered', resolved_at=? WHERE id='P9' AND state='pending'`, now)
	mustExec(t, db, `UPDATE permission_requests SET state='released', release_reason='native_answered' WHERE id='P9'`)
}

func TestOnlyOneActiveKeyPerDevicePurpose(t *testing.T) {
	db := migrated(t)
	now := int64(1)
	mustExec(t, db, `INSERT INTO devices(id,name,platform,scopes,push_key_ref,paired_at) VALUES('D1','iPhone','ios','["observe"]','ref',?)`, now)
	key := `INSERT INTO device_keys(id,device_id,purpose,algorithm,public_key,access_control,created_at,revoked_at) VALUES(?,?,?,?,?,?,?,?)`
	mustExec(t, db, key, "K1", "D1", "approval", "ecdsa-p256-sha256", []byte{4}, "privateKeyUsage+biometryCurrentSet", now, nil)
	if err := exec(t, db, key, "K2", "D1", "approval", "ecdsa-p256-sha256", []byte{4}, "x", now, nil); err == nil {
		t.Fatal("two active approval keys for one device were accepted")
	}
	mustExec(t, db, `UPDATE device_keys SET revoked_at=?, revoked_reason='rekey' WHERE id='K1'`, now)
	mustExec(t, db, key, "K2", "D1", "approval", "ecdsa-p256-sha256", []byte{4}, "x", now, nil)
	mustExec(t, db, key, "K3", "D1", "device", "ecdsa-p256-sha256", []byte{4}, "x", now, nil)
	if err := exec(t, db, key, "K4", "D1", "device", "rsa", []byte{4}, "x", now, nil); err == nil {
		t.Fatal("unsupported algorithm accepted")
	}
}

func TestOneDecisionPerRequestAndPerChallenge(t *testing.T) {
	db := migrated(t)
	now := int64(1)
	mustExec(t, db, `INSERT INTO sessions(id,claude_session_id,status,started_at,last_event_at) VALUES('S1','c1','idle',?,?)`, now, now)
	mustExec(t, db, `INSERT INTO devices(id,name,platform,scopes,push_key_ref,paired_at) VALUES('D1','iPhone','ios','[]','r',?)`, now)
	mustExec(t, db, `INSERT INTO device_keys(id,device_id,purpose,algorithm,public_key,access_control,created_at) VALUES('K1','D1','device','ecdsa-p256-sha256',x'04','pku',?)`, now)
	for i, id := range []string{"P1", "P2"} {
		_ = i
		mustExec(t, db, `INSERT INTO permission_requests(id,session_id,tool_name,input_summary,input_hash,state,hold_seconds,requested_at,expires_at) VALUES(?, 'S1','Bash','{}','h','pending',60,?,?)`, id, now, now)
	}
	for _, c := range []string{"C1", "C2"} {
		mustExec(t, db, `INSERT INTO auth_challenges(id,nonce_hash,device_id,purpose,created_at,expires_at) VALUES(?,?, 'D1','decision',?,?)`, c, []byte(c), now, now+90000)
	}
	ins := `INSERT INTO permission_decisions(id,request_id,kind,device_id,signing_key_id,statement,signature,challenge_id,hook_output,decided_at,idempotency_key) VALUES(?,?,?,'D1','K1',x'7b7d',x'30',?,'{}',?,?)`
	mustExec(t, db, ins, "X1", "P1", "deny", "C1", now, "idem1")
	if exec(t, db, ins, "X2", "P1", "deny", "C2", now, "idem2") == nil {
		t.Error("second decision for the same request accepted")
	}
	if exec(t, db, ins, "X3", "P2", "deny", "C1", now, "idem3") == nil {
		t.Error("challenge reused for another decision")
	}
	if exec(t, db, ins, "X4", "P2", "allow_forever", "C2", now, "idem4") == nil {
		t.Error("decision kind outside the enum accepted")
	}
	if exec(t, db, ins, "X5", "P2", "deny", "C2", now, "idem1") == nil {
		t.Error("idempotency key reused")
	}
}

func TestMigrationFilesAreWellFormed(t *testing.T) {
	all, err := migrations.All()
	if err != nil || len(all) == 0 {
		t.Fatalf("%v %d", err, len(all))
	}
	for _, m := range all {
		if !strings.HasPrefix(strings.TrimSpace(m.SQL), "--") {
			t.Errorf("%04d_%s should start with a comment explaining it", m.Version, m.Name)
		}
		if strings.Contains(strings.ToUpper(m.SQL), "DROP TABLE") {
			t.Errorf("%04d_%s drops a table: audit_log, permission_* and device_keys must never be lost", m.Version, m.Name)
		}
	}
}
