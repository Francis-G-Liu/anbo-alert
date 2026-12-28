package store_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"anbo-alert/internal/crypto"
	"anbo-alert/internal/domain"
	"anbo-alert/internal/store"
)

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	box, err := crypto.NewBox(key)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(t.TempDir(), "nested", "anbo.db")
	st, err := store.Open(dbPath, box)
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func mustUser(t *testing.T, st *store.Store, username string, role domain.Role) *domain.User {
	t.Helper()
	u := &domain.User{
		Username:     username,
		DisplayName:  username,
		Email:        username + "@local",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA",
		Role:         role,
		Active:       true,
		Timezone:     "UTC",
	}
	if err := st.CreateUser(context.Background(), u); err != nil {
		t.Fatalf("CreateUser(%s) failed: %v", username, err)
	}
	return u
}

func TestEncryptionAtRestForMonitorAndBark(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	owner := mustUser(t, st, "alice", domain.RoleOperator)

	// Monitor with sensitive secret inside config JSON.
	secretPass := "UltraSecretDBPass!9988"
	mon := &domain.Monitor{
		OwnerID:     owner.ID,
		Name:        "Prod Postgres",
		Type:        domain.TypePostgres,
		Config:      json.RawMessage(`{"dsn":"postgres://admin:` + secretPass + `@10.0.0.5:5432/app"}`),
		IntervalSec: 30,
		Enabled:     true,
	}
	if err := st.CreateMonitor(ctx, mon); err != nil {
		t.Fatalf("CreateMonitor failed: %v", err)
	}

	var rawConfigEnc string
	if err := st.DB().QueryRowContext(ctx, "SELECT config_enc FROM monitors WHERE id = ?", mon.ID).Scan(&rawConfigEnc); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rawConfigEnc, "enc:v1:") {
		t.Fatalf("expected encrypted config_enc prefix, got %q", rawConfigEnc)
	}
	if strings.Contains(rawConfigEnc, secretPass) {
		t.Fatal("plaintext secret leaked into monitors.config_enc")
	}

	gotMon, err := st.GetMonitor(ctx, mon.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotMon.Config), secretPass) {
		t.Fatalf("decrypted monitor config missing secret: %s", string(gotMon.Config))
	}

	// Bark channel with sensitive device keys, auth headers, enc key, and fixed IV.
	devKey := "bark-device-secret-key-XYZ123"
	authVal := "Bearer super-secret-token-7890"
	encKey := "1234567890123456"
	fixedIV := "abcdefghijklmnop"
	ch := &domain.BarkChannel{
		OwnerID:     owner.ID,
		Name:        "iPhone Primary",
		ServerURL:   "https://api.day.app/",
		DeviceKeys:  []string{devKey},
		AuthHeaders: map[string]string{"Authorization": authVal},
		EncEnabled:  true,
		EncKey:      encKey,
		EncIVMode:   "fixed",
		EncFixedIV:  fixedIV,
		Enabled:     true,
	}
	if err := st.CreateBarkChannel(ctx, ch); err != nil {
		t.Fatalf("CreateBarkChannel failed: %v", err)
	}

	var kEnc, hEnc, ekEnc, ivEnc string
	if err := st.DB().QueryRowContext(ctx,
		"SELECT device_keys_enc, auth_headers_enc, enc_key_enc, enc_fixed_iv_enc FROM bark_channels WHERE id = ?",
		ch.ID,
	).Scan(&kEnc, &hEnc, &ekEnc, &ivEnc); err != nil {
		t.Fatal(err)
	}
	for name, val := range map[string]string{"device_keys_enc": kEnc, "auth_headers_enc": hEnc, "enc_key_enc": ekEnc, "enc_fixed_iv_enc": ivEnc} {
		if !strings.HasPrefix(val, "enc:v1:") {
			t.Fatalf("%s missing enc:v1: prefix: %q", name, val)
		}
	}
	if strings.Contains(kEnc, devKey) || strings.Contains(hEnc, authVal) || strings.Contains(ekEnc, encKey) || strings.Contains(ivEnc, fixedIV) {
		t.Fatal("plaintext Bark secret leaked into SQLite")
	}

	gotCh, err := st.GetBarkChannel(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotCh.DeviceKeys) != 1 || gotCh.DeviceKeys[0] != devKey {
		t.Fatalf("decrypted device keys mismatch: %+v", gotCh.DeviceKeys)
	}
	if gotCh.AuthHeaders["Authorization"] != authVal || gotCh.EncKey != encKey || gotCh.EncFixedIV != fixedIV {
		t.Fatal("decrypted Bark secrets mismatch")
	}
	if len(gotCh.MaskedKeys) != 1 || gotCh.MaskedKeys[0] != "****Z123" {
		t.Fatalf("unexpected masked key: %+v", gotCh.MaskedKeys)
	}
	if len(gotCh.AuthHeaderKeys) != 1 || gotCh.AuthHeaderKeys[0] != "Authorization" {
		t.Fatalf("unexpected auth header keys: %+v", gotCh.AuthHeaderKeys)
	}
	if gotCh.EncKeyMasked != "****3456" || gotCh.EncFixedIVMask != "****mnop" {
		t.Fatalf("unexpected enc masks: key=%q iv=%q", gotCh.EncKeyMasked, gotCh.EncFixedIVMask)
	}
	if gotCh.ServerURL != "https://api.day.app" {
		t.Fatalf("expected trailing slash trimmed, got %q", gotCh.ServerURL)
	}
}

func TestCascadingACLAndSharedIsolation(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	admin := mustUser(t, st, "admin", domain.RoleAdmin)
	alice := mustUser(t, st, "alice", domain.RoleOperator)
	bob := mustUser(t, st, "bob", domain.RoleMember)
	carol := mustUser(t, st, "carol", domain.RoleViewer)

	// Alice owns group -> node -> monitor (all private).
	gPriv := &domain.Group{OwnerID: alice.ID, Name: "Core Infra", Shared: false}
	if err := st.CreateGroup(ctx, gPriv); err != nil {
		t.Fatal(err)
	}
	nPriv := &domain.Node{OwnerID: alice.ID, GroupID: gPriv.ID, Name: "vps-1", Host: "10.0.0.1", Shared: false}
	if err := st.CreateNode(ctx, nPriv); err != nil {
		t.Fatal(err)
	}
	mPriv := &domain.Monitor{OwnerID: alice.ID, NodeID: nPriv.ID, Name: "SSH", Type: domain.TypeSSH, Enabled: true, Shared: false}
	if err := st.CreateMonitor(ctx, mPriv); err != nil {
		t.Fatal(err)
	}

	// Shared group/node/monitor owned by Alice.
	gShared := &domain.Group{OwnerID: alice.ID, Name: "Shared Services", Shared: true}
	if err := st.CreateGroup(ctx, gShared); err != nil {
		t.Fatal(err)
	}
	mShared := &domain.Monitor{OwnerID: alice.ID, GroupID: gShared.ID, Name: "Status Page", Type: domain.TypeHTTP, Enabled: true, Shared: true}
	if err := st.CreateMonitor(ctx, mShared); err != nil {
		t.Fatal(err)
	}

	// Admin always has manage; owner always has manage; outsiders have none on private.
	checkAccess := func(u *domain.User, rt domain.ResourceType, id string, want domain.AccessLevel) {
		t.Helper()
		got, err := st.EffectiveAccess(ctx, u, rt, id)
		if err != nil {
			t.Fatalf("EffectiveAccess(%s, %s, %s) err: %v", u.Username, rt, id, err)
		}
		if got != want {
			t.Fatalf("EffectiveAccess(%s, %s, %s) = %q, want %q", u.Username, rt, id, got, want)
		}
	}

	checkAccess(admin, domain.ResourceMonitor, mPriv.ID, domain.AccessManage)
	checkAccess(alice, domain.ResourceMonitor, mPriv.ID, domain.AccessManage)
	checkAccess(bob, domain.ResourceGroup, gPriv.ID, domain.AccessNone)
	checkAccess(bob, domain.ResourceNode, nPriv.ID, domain.AccessNone)
	checkAccess(bob, domain.ResourceMonitor, mPriv.ID, domain.AccessNone)

	// Shared resources grant read-only view to all active users.
	checkAccess(carol, domain.ResourceGroup, gShared.ID, domain.AccessView)
	checkAccess(carol, domain.ResourceMonitor, mShared.ID, domain.AccessView)
	checkAccess(carol, domain.ResourceMonitor, mPriv.ID, domain.AccessNone)

	// Grant Bob operate on group -> cascades through node -> monitor (even though monitor.GroupID is empty!).
	if err := st.CreateGrant(ctx, &domain.ResourceGrant{
		SubjectID:    bob.ID,
		ResourceType: domain.ResourceGroup,
		ResourceID:   gPriv.ID,
		AccessLevel:  domain.AccessOperate,
		GrantedBy:    alice.ID,
	}); err != nil {
		t.Fatal(err)
	}
	checkAccess(bob, domain.ResourceGroup, gPriv.ID, domain.AccessOperate)
	checkAccess(bob, domain.ResourceNode, nPriv.ID, domain.AccessOperate)
	checkAccess(bob, domain.ResourceMonitor, mPriv.ID, domain.AccessOperate)

	// Higher grant on node overrides group grant for Bob (manage > operate).
	if err := st.CreateGrant(ctx, &domain.ResourceGrant{
		SubjectID:    bob.ID,
		ResourceType: domain.ResourceNode,
		ResourceID:   nPriv.ID,
		AccessLevel:  domain.AccessManage,
		GrantedBy:    alice.ID,
	}); err != nil {
		t.Fatal(err)
	}
	checkAccess(bob, domain.ResourceGroup, gPriv.ID, domain.AccessOperate)
	checkAccess(bob, domain.ResourceNode, nPriv.ID, domain.AccessManage)
	checkAccess(bob, domain.ResourceMonitor, mPriv.ID, domain.AccessManage)

	// Lower grant directly on monitor does NOT downgrade inherited manage rank.
	if err := st.CreateGrant(ctx, &domain.ResourceGrant{
		SubjectID:    bob.ID,
		ResourceType: domain.ResourceMonitor,
		ResourceID:   mPriv.ID,
		AccessLevel:  domain.AccessView,
		GrantedBy:    alice.ID,
	}); err != nil {
		t.Fatal(err)
	}
	checkAccess(bob, domain.ResourceMonitor, mPriv.ID, domain.AccessManage)

	// Expired grant confers no access.
	past := time.Now().UTC().Add(-time.Hour)
	if err := st.CreateGrant(ctx, &domain.ResourceGrant{
		SubjectID:    carol.ID,
		ResourceType: domain.ResourceMonitor,
		ResourceID:   mPriv.ID,
		AccessLevel:  domain.AccessManage,
		GrantedBy:    alice.ID,
		ExpiresAt:    &past,
	}); err != nil {
		t.Fatal(err)
	}
	checkAccess(carol, domain.ResourceMonitor, mPriv.ID, domain.AccessNone)

	// Global alert rule created by Carol must NOT match Alice's private monitor!
	if err := st.CreateAlertRule(ctx, &domain.AlertRule{
		OwnerID:   carol.ID,
		Name:      "Carol Global",
		ScopeType: domain.ResourceGlobal,
		Events:    []domain.AlertEventType{domain.EventDown},
		Enabled:   true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAlertRule(ctx, &domain.AlertRule{
		OwnerID:   alice.ID,
		Name:      "Alice Group",
		ScopeType: domain.ResourceGroup,
		ScopeID:   gPriv.ID,
		Events:    []domain.AlertEventType{domain.EventDown},
		Enabled:   true,
	}); err != nil {
		t.Fatal(err)
	}
	rules, err := st.ListAlertRulesForMonitor(ctx, mPriv)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || rules[0].Name != "Alice Group" {
		t.Fatalf("expected only Alice's group rule, got %+v", rules)
	}

	// Effective access summary for Carol only lists shared items.
	summary, err := st.GetUserEffectiveAccessSummary(ctx, carol)
	if err != nil {
		t.Fatal(err)
	}
	if len(summary.Groups) != 1 || len(summary.Monitors) != 1 || len(summary.Nodes) != 0 {
		t.Fatalf("unexpected Carol summary: groups=%d nodes=%d monitors=%d",
			len(summary.Groups), len(summary.Nodes), len(summary.Monitors))
	}

	// Dashboard summary strictly scoped.
	sumCarol, err := st.GetDashboardSummaryForUser(ctx, carol)
	if err != nil {
		t.Fatal(err)
	}
	if sumCarol.TotalGroups != 1 || sumCarol.TotalNodes != 0 || sumCarol.TotalMonitors != 1 {
		t.Fatalf("unexpected Carol dashboard summary: %+v", sumCarol)
	}
}

func TestOwnershipTransferAndUserDeletion(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	alice := mustUser(t, st, "alice", domain.RoleOperator)
	bob := mustUser(t, st, "bob", domain.RoleOperator)

	g := &domain.Group{OwnerID: alice.ID, Name: "Edge"}
	if err := st.CreateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	n := &domain.Node{OwnerID: alice.ID, GroupID: g.ID, Name: "edge-1"}
	if err := st.CreateNode(ctx, n); err != nil {
		t.Fatal(err)
	}
	m := &domain.Monitor{OwnerID: alice.ID, NodeID: n.ID, Name: "HTTP", Type: domain.TypeHTTP, Enabled: true}
	if err := st.CreateMonitor(ctx, m); err != nil {
		t.Fatal(err)
	}
	inc := &domain.Incident{OwnerID: alice.ID, MonitorID: m.ID, NodeID: n.ID, Severity: "critical", Summary: "down"}
	if err := st.CreateIncident(ctx, inc); err != nil {
		t.Fatal(err)
	}

	// Deleting Alice while she owns resources fails with ErrConflict.
	if err := st.DeleteUser(ctx, alice.ID); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict deleting user with owned resources, got %v", err)
	}

	counts, err := st.CountUserResources(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if counts.Groups != 1 || counts.Nodes != 1 || counts.Monitors != 1 || counts.Incidents != 1 {
		t.Fatalf("unexpected resource counts: %+v", counts)
	}

	// Transfer all owned resources to Bob.
	if err := st.TransferOwnership(ctx, alice.ID, bob.ID, "", ""); err != nil {
		t.Fatalf("TransferOwnership failed: %v", err)
	}
	gotM, _ := st.GetMonitor(ctx, m.ID)
	gotInc, _ := st.GetIncident(ctx, inc.ID)
	if gotM.OwnerID != bob.ID || gotInc.OwnerID != bob.ID {
		t.Fatalf("expected Bob ownership, got monitor=%s incident=%s", gotM.OwnerID, gotInc.OwnerID)
	}

	// Now Alice can be deleted cleanly.
	if err := st.DeleteUser(ctx, alice.ID); err != nil {
		t.Fatalf("expected DeleteUser to succeed after transfer, got %v", err)
	}
}

func TestRollupsCleanupAndNodeStatus(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	owner := mustUser(t, st, "ops", domain.RoleOperator)

	n := &domain.Node{OwnerID: owner.ID, Name: "db-node"}
	if err := st.CreateNode(ctx, n); err != nil {
		t.Fatal(err)
	}
	m := &domain.Monitor{OwnerID: owner.ID, NodeID: n.ID, Name: "TCP 5432", Type: domain.TypeTCP, Enabled: true}
	if err := st.CreateMonitor(ctx, m); err != nil {
		t.Fatal(err)
	}

	// UpdateMonitorState refreshes derived node status.
	now := time.Now().UTC().Truncate(time.Second)
	if err := st.UpdateMonitorState(ctx, m.ID, store.MonitorStateUpdate{
		Status:      domain.StatusDown,
		LastCheckAt: &now,
		LastError:   "connection refused",
	}); err != nil {
		t.Fatal(err)
	}
	gotN, err := st.GetNode(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotN.DerivedStatus != domain.StatusDown || gotN.DownCount != 1 || gotN.MonitorCount != 1 {
		t.Fatalf("unexpected node derived state: %+v", gotN)
	}

	// Insert recent check results across one hour + one old check beyond raw retention.
	hourBase := now.Truncate(time.Hour)
	for i, sample := range []struct {
		st  domain.MonitorStatus
		lat float64
	}{
		{domain.StatusUp, 10},
		{domain.StatusUp, 20},
		{domain.StatusDegraded, 30},
		{domain.StatusDown, 100},
	} {
		if err := st.InsertCheckResult(ctx, &domain.CheckResult{
			MonitorID: m.ID,
			Status:    sample.st,
			LatencyMS: sample.lat,
			CheckedAt: hourBase.Add(time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}
	oldCheckTime := now.Add(-40 * 24 * time.Hour)
	if err := st.InsertCheckResult(ctx, &domain.CheckResult{
		MonitorID: m.ID,
		Status:    domain.StatusUp,
		LatencyMS: 5,
		CheckedAt: oldCheckTime,
	}); err != nil {
		t.Fatal(err)
	}

	written, err := st.ComputeRollupsSince(ctx, hourBase)
	if err != nil {
		t.Fatalf("ComputeRollupsSince failed: %v", err)
	}
	if written != 2 { // 1 hour + 1 day bucket
		t.Fatalf("expected 2 rollup buckets, got %d", written)
	}
	hourly, err := st.ListRollups(ctx, m.ID, "hour", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(hourly) != 1 || hourly[0].TotalChecks != 4 || hourly[0].UpCount != 2 || hourly[0].DegradedCount != 1 || hourly[0].DownCount != 1 {
		t.Fatalf("unexpected hourly rollup: %+v", hourly)
	}
	if hourly[0].UptimePercent != 75.0 || hourly[0].MaxLatencyMS != 100 || hourly[0].P95LatencyMS != 100 {
		t.Fatalf("unexpected rollup metrics: %+v", hourly[0])
	}

	// Insert expired session & expired grant and old rollups for cleanup verification.
	past := now.Add(-time.Hour)
	_ = st.CreateSession(ctx, &domain.Session{
		UserID:           owner.ID,
		RefreshTokenHash: crypto.SHA256Hex("expired-rt"),
		ExpiresAt:        past,
	})
	_ = st.CreateGrant(ctx, &domain.ResourceGrant{
		SubjectID:    owner.ID,
		ResourceType: domain.ResourceMonitor,
		ResourceID:   m.ID,
		AccessLevel:  domain.AccessView,
		ExpiresAt:    &past,
	})
	_ = st.UpsertRollup(ctx, &domain.CheckRollup{
		MonitorID:   m.ID,
		BucketType:  "hour",
		BucketStart: now.Add(-100 * 24 * time.Hour),
		TotalChecks: 1,
	})
	_ = st.UpsertRollup(ctx, &domain.CheckRollup{
		MonitorID:   m.ID,
		BucketType:  "day",
		BucketStart: now.Add(-400 * 24 * time.Hour),
		TotalChecks: 1,
	})

	cStats, err := st.CleanupOldRecords(ctx, 30, 90, 365)
	if err != nil {
		t.Fatalf("CleanupOldRecords failed: %v", err)
	}
	if cStats.CheckResults != 1 || cStats.HourlyRollups != 1 || cStats.DailyRollups != 1 || cStats.Sessions != 1 || cStats.Grants != 1 {
		t.Fatalf("unexpected cleanup stats: %+v", cStats)
	}

	// Verify DBStats, CheckpointWAL, and VacuumInto.
	if err := st.CheckpointWAL(ctx); err != nil {
		t.Fatalf("CheckpointWAL failed: %v", err)
	}
	dbStats, err := st.DBStats(ctx)
	if err != nil {
		t.Fatalf("DBStats failed: %v", err)
	}
	if dbStats.TableCounts["monitors"] != 1 || dbStats.TableCounts["check_results"] != 4 {
		t.Fatalf("unexpected DBStats table counts: %+v", dbStats.TableCounts)
	}

	backupPath := filepath.Join(t.TempDir(), "backup.db")
	if err := st.VacuumInto(ctx, backupPath); err != nil {
		t.Fatalf("VacuumInto failed: %v", err)
	}
	if fi, err := os.Stat(backupPath); err != nil || fi.Size() == 0 {
		t.Fatalf("expected non-empty backup db, err=%v", err)
	}
}

func TestSessionsAPIKeysDevicesMaintenanceAndNotifyLogs(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	u := mustUser(t, st, "dev", domain.RoleMember)

	// Sessions
	sess := &domain.Session{
		UserID:           u.ID,
		RefreshTokenHash: crypto.SHA256Hex("rt-1"),
		DeviceName:       "iPhone 16 Pro",
		Platform:         "ios",
		ExpiresAt:        time.Now().UTC().Add(24 * time.Hour),
	}
	if err := st.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeSession(ctx, sess.ID); err != nil {
		t.Fatal(err)
	}
	gotSess, err := st.GetSessionByID(ctx, sess.ID)
	if err != nil || gotSess.RevokedAt == nil {
		t.Fatalf("expected revoked session, got %+v err=%v", gotSess, err)
	}

	// API Keys
	ak := &domain.APIKey{
		UserID:    u.ID,
		Name:      "Shortcut",
		KeyPrefix: "ab_1234",
		KeyHash:   crypto.SHA256Hex("ab_1234_secret"),
		Scopes:    []string{"monitors.read"},
	}
	if err := st.CreateAPIKey(ctx, ak); err != nil {
		t.Fatal(err)
	}
	gotAK, err := st.GetAPIKeyByHash(ctx, ak.KeyHash)
	if err != nil || gotAK.Name != "Shortcut" {
		t.Fatalf("unexpected APIKey: %+v err=%v", gotAK, err)
	}
	if err := st.RevokeAPIKey(ctx, ak.ID, u.ID); err != nil {
		t.Fatal(err)
	}

	// Device registrations encrypted at rest
	dev := &domain.DeviceRegistration{
		UserID:      u.ID,
		Platform:    "ios",
		DeviceToken: "apns-secret-device-token-abcd",
		DeviceName:  "My iPhone",
	}
	if err := st.UpsertDeviceRegistration(ctx, dev); err != nil {
		t.Fatal(err)
	}
	devices, err := st.ListUserDevices(ctx, u.ID)
	if err != nil || len(devices) != 1 || devices[0].DeviceToken != dev.DeviceToken || devices[0].MaskedToken != "****abcd" {
		t.Fatalf("unexpected devices: %+v err=%v", devices, err)
	}

	// Notification retry queue
	nl := &domain.NotificationLog{
		OwnerID:   u.ID,
		ChannelID: "ch-1",
		EventType: domain.EventDown,
		Status:    domain.NotifyPending,
	}
	if err := st.CreateNotificationLog(ctx, nl); err != nil {
		t.Fatal(err)
	}
	due, err := st.ListDuePendingNotifications(ctx, time.Now().UTC(), 10)
	if err != nil || len(due) != 1 {
		t.Fatalf("expected 1 due notification, got %d err=%v", len(due), err)
	}
	nl.Status = domain.NotifyFailed
	nl.ErrorMsg = "timeout"
	if err := st.UpdateNotificationLog(ctx, nl); err != nil {
		t.Fatal(err)
	}
	if err := st.ResetNotificationForRetry(ctx, nl.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	due, err = st.ListDuePendingNotifications(ctx, time.Now().UTC().Add(time.Second), 10)
	if err != nil || len(due) != 1 {
		t.Fatalf("expected notification requeued, got %d err=%v", len(due), err)
	}

	// Settings & Audit logs
	if err := st.SetSetting(ctx, "site.name", "Anbo Alert"); err != nil {
		t.Fatal(err)
	}
	if v, err := st.GetSetting(ctx, "site.name"); err != nil || v != "Anbo Alert" {
		t.Fatalf("unexpected setting: %q err=%v", v, err)
	}
	if err := st.InsertAuditLog(ctx, &domain.AuditLog{
		UserID:   u.ID,
		Username: u.Username,
		Action:   "test.action",
		Meta:     map[string]any{"k": "v"},
	}); err != nil {
		t.Fatal(err)
	}
	audits, err := st.ListAuditLogs(ctx, store.AuditLogFilter{UserID: u.ID})
	if err != nil || len(audits) != 1 || audits[0].Action != "test.action" {
		t.Fatalf("unexpected audits: %+v err=%v", audits, err)
	}

	// Maintenance (fixed + recurring cron)
	now := time.Now().UTC()
	mw := &domain.MaintenanceWindow{
		OwnerID:               u.ID,
		Name:                  "Upgrade",
		ScopeType:             domain.ResourceGlobal,
		StartsAt:              now.Add(-time.Minute),
		EndsAt:                now.Add(time.Hour),
		SuppressNotifications: true,
		Enabled:               true,
	}
	if err := st.CreateMaintenance(ctx, mw); err != nil {
		t.Fatal(err)
	}
	active, err := st.ListActiveMaintenance(ctx, now)
	if err != nil || len(active) != 1 {
		t.Fatalf("expected 1 active maintenance, got %d err=%v", len(active), err)
	}
}
