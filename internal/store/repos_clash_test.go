package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"anbo-alert/internal/domain"
	"anbo-alert/internal/store"
)

func TestClashEncryptionAtRest(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	owner := mustUser(t, st, "clash_enc", domain.RoleOperator)

	secretToken := "super-secret-sub-token-987654"
	subURL := "https://sub.example.com/api/v1/subscribe?token=" + secretToken
	authHeaderVal := "Bearer very-secret-header-value-4321"
	sub := &domain.ClashSubscription{
		OwnerID:    owner.ID,
		Name:       "Primary Sub",
		SourceType: "url",
		URL:        subURL,
		Headers: map[string]string{
			"Authorization": authHeaderVal,
			"X-Custom":      "custom-secret-5555",
		},
		Enabled: true,
	}
	if err := st.CreateClashSubscription(ctx, sub); err != nil {
		t.Fatalf("CreateClashSubscription failed: %v", err)
	}

	var rawURLEnc, rawURLMasked, rawHeadersEnc, rawHeaderKeys string
	if err := st.DB().QueryRowContext(ctx,
		"SELECT url_enc, url_masked, headers_enc, header_keys_json FROM clash_subscriptions WHERE id = ?",
		sub.ID,
	).Scan(&rawURLEnc, &rawURLMasked, &rawHeadersEnc, &rawHeaderKeys); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rawURLEnc, "enc:v1:") || !strings.HasPrefix(rawHeadersEnc, "enc:v1:") {
		t.Fatalf("expected enc:v1: prefixes, got url=%q headers=%q", rawURLEnc, rawHeadersEnc)
	}
	if strings.Contains(rawURLEnc, secretToken) || strings.Contains(rawURLMasked, secretToken) {
		t.Fatal("plaintext subscription token leaked into SQLite")
	}
	if strings.Contains(rawHeadersEnc, authHeaderVal) || strings.Contains(rawHeadersEnc, "custom-secret-5555") {
		t.Fatal("plaintext subscription headers leaked into SQLite")
	}
	if rawURLMasked != "https://sub.example.com/****" {
		t.Fatalf("unexpected url_masked: %q", rawURLMasked)
	}

	gotSub, err := st.GetClashSubscription(ctx, sub.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotSub.URL != subURL {
		t.Fatalf("decrypted URL mismatch: got %q", gotSub.URL)
	}
	if gotSub.Headers["Authorization"] != authHeaderVal || gotSub.Headers["X-Custom"] != "custom-secret-5555" {
		t.Fatalf("decrypted headers mismatch: %+v", gotSub.Headers)
	}
	if !slices.Equal(gotSub.HeaderKeys, []string{"Authorization", "X-Custom"}) {
		t.Fatalf("unexpected header keys: %+v", gotSub.HeaderKeys)
	}

	proxyPassword := "trojan-ultra-secret-pass-XYZ"
	proxyUUID := "9f8c7b6a-1234-4567-89ab-cdef01234567"
	nodes := []*domain.ClashNode{
		{
			StableKey: "node-trojan-1",
			Name:      "HK 01",
			Protocol:  "Trojan",
			Server:    "hk1.example.com",
			Port:      443,
			UDP:       true,
			Config:    json.RawMessage(`{"type":"trojan","password":"` + proxyPassword + `","uuid":"` + proxyUUID + `"}`),
		},
	}
	added, updated, removed, err := st.SyncClashNodes(ctx, sub.ID, owner.ID, nodes)
	if err != nil {
		t.Fatalf("SyncClashNodes failed: %v", err)
	}
	if added != 1 || updated != 0 || removed != 0 {
		t.Fatalf("unexpected sync counts: added=%d updated=%d removed=%d", added, updated, removed)
	}

	var rawConfigEnc string
	if err := st.DB().QueryRowContext(ctx,
		"SELECT config_enc FROM clash_nodes WHERE subscription_id = ?", sub.ID,
	).Scan(&rawConfigEnc); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rawConfigEnc, "enc:v1:") {
		t.Fatalf("expected enc:v1: prefix on config_enc, got %q", rawConfigEnc)
	}
	if strings.Contains(rawConfigEnc, proxyPassword) || strings.Contains(rawConfigEnc, proxyUUID) {
		t.Fatal("plaintext proxy password/UUID leaked into clash_nodes.config_enc")
	}

	gotNode, err := st.GetClashNode(ctx, nodes[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotNode.Protocol != "trojan" {
		t.Fatalf("expected normalized lowercase protocol, got %q", gotNode.Protocol)
	}
	if !strings.Contains(string(gotNode.Config), proxyPassword) || !strings.Contains(string(gotNode.Config), proxyUUID) {
		t.Fatalf("decrypted node config missing secrets: %s", string(gotNode.Config))
	}
}

func TestClashSubscriptionCRUDCountsAndDueAutoSync(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	alice := mustUser(t, st, "alice_clash", domain.RoleOperator)
	bob := mustUser(t, st, "bob_clash", domain.RoleOperator)

	now := time.Now().UTC().Truncate(time.Millisecond)

	// 1. Enabled URL sub, never synced -> due.
	subNever := &domain.ClashSubscription{
		OwnerID:         alice.ID,
		Name:            "Never Synced",
		SourceType:      "url",
		URL:             "https://a.example.com/sub?k=1",
		SyncIntervalMin: 30,
		Enabled:         true,
	}
	// 2. Enabled URL sub, synced 60m ago with 30m interval -> due.
	subStale := &domain.ClashSubscription{
		OwnerID:         alice.ID,
		Name:            "Stale Sub",
		SourceType:      "url",
		URL:             "https://b.example.com/sub?k=2",
		SyncIntervalMin: 30,
		Enabled:         true,
	}
	// 3. Enabled URL sub, synced 10m ago with 30m interval -> NOT due.
	subFresh := &domain.ClashSubscription{
		OwnerID:         bob.ID,
		Name:            "Fresh Sub",
		SourceType:      "url",
		URL:             "https://c.example.com/sub?k=3",
		SyncIntervalMin: 30,
		Enabled:         true,
	}
	// 4. Disabled URL sub -> NOT due.
	subDisabled := &domain.ClashSubscription{
		OwnerID:         bob.ID,
		Name:            "Disabled Sub",
		SourceType:      "url",
		URL:             "https://d.example.com/sub?k=4",
		SyncIntervalMin: 10,
		Enabled:         false,
	}
	// 5. Manual interval (0) -> NOT due.
	subManual := &domain.ClashSubscription{
		OwnerID:         bob.ID,
		Name:            "Manual Sub",
		SourceType:      "url",
		URL:             "https://e.example.com/sub?k=5",
		SyncIntervalMin: 0,
		Enabled:         true,
	}
	// 6. YAML source with interval -> NOT due (only source_type='url').
	subYAML := &domain.ClashSubscription{
		OwnerID:         alice.ID,
		Name:            "YAML Sub",
		SourceType:      "yaml",
		SyncIntervalMin: 15,
		Enabled:         true,
	}

	for _, s := range []*domain.ClashSubscription{subNever, subStale, subFresh, subDisabled, subManual, subYAML} {
		if err := st.CreateClashSubscription(ctx, s); err != nil {
			t.Fatalf("CreateClashSubscription(%s) failed: %v", s.Name, err)
		}
	}

	// Verify defaults populated on create.
	if subNever.UserAgent == "" || subNever.TestURL == "" || subNever.SpeedTestURL == "" || subNever.SpeedMaxBytes <= 0 || subNever.SpeedMaxDurationS <= 0 {
		t.Fatalf("expected defaults populated, got %+v", subNever)
	}

	expire := now.Add(30 * 24 * time.Hour)
	if err := st.UpdateClashSubscriptionSyncMeta(ctx, subStale.ID, 100, 200, 1000, &expire, "ok", "", now.Add(-60*time.Minute)); err != nil {
		t.Fatalf("UpdateClashSubscriptionSyncMeta(stale) failed: %v", err)
	}
	if err := st.UpdateClashSubscriptionSyncMeta(ctx, subFresh.ID, 50, 75, 500, nil, "ok", "", now.Add(-10*time.Minute)); err != nil {
		t.Fatalf("UpdateClashSubscriptionSyncMeta(fresh) failed: %v", err)
	}

	// Invalid source_type rejected.
	if err := st.CreateClashSubscription(ctx, &domain.ClashSubscription{
		OwnerID:    alice.ID,
		Name:       "Bad",
		SourceType: "ftp",
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid source_type, got %v", err)
	}

	// Verify ListClashSubscriptions scoping (owner vs admin empty ownerID).
	aliceSubs, err := st.ListClashSubscriptions(ctx, alice.ID)
	if err != nil || len(aliceSubs) != 3 {
		t.Fatalf("expected 3 alice subs, got %d err=%v", len(aliceSubs), err)
	}
	allSubs, err := st.ListClashSubscriptions(ctx, "")
	if err != nil || len(allSubs) != 6 {
		t.Fatalf("expected 6 total subs for admin, got %d err=%v", len(allSubs), err)
	}

	// Verify ListDueAutoSyncSubscriptions returns only subNever and subStale.
	due, err := st.ListDueAutoSyncSubscriptions(ctx, now)
	if err != nil {
		t.Fatalf("ListDueAutoSyncSubscriptions failed: %v", err)
	}
	if len(due) != 2 {
		t.Fatalf("expected 2 due subscriptions, got %d: %+v", len(due), due)
	}
	dueIDs := map[string]bool{due[0].ID: true, due[1].ID: true}
	if !dueIDs[subNever.ID] || !dueIDs[subStale.ID] {
		t.Fatalf("unexpected due subscription IDs: %+v", dueIDs)
	}

	// Sync meta fields persisted and NOT clobbered by UpdateClashSubscription.
	gotStale, err := st.GetClashSubscription(ctx, subStale.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotStale.UploadBytes != 100 || gotStale.DownloadBytes != 200 || gotStale.TotalBytes != 1000 || gotStale.LastSyncStatus != "ok" || gotStale.ExpireAt == nil {
		t.Fatalf("unexpected sync meta: %+v", gotStale)
	}
	gotStale.Name = "Stale Sub Renamed"
	gotStale.URL = "https://b2.example.com/sub?new=secret99"
	gotStale.Headers = map[string]string{"X-Api-Key": "new-key-1234"}
	gotStale.SyncIntervalMin = 120
	if err := st.UpdateClashSubscription(ctx, gotStale); err != nil {
		t.Fatalf("UpdateClashSubscription failed: %v", err)
	}
	gotAfterUpdate, err := st.GetClashSubscription(ctx, subStale.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotAfterUpdate.Name != "Stale Sub Renamed" || gotAfterUpdate.URLMasked != "https://b2.example.com/****" || gotAfterUpdate.SyncIntervalMin != 120 {
		t.Fatalf("unexpected updated fields: %+v", gotAfterUpdate)
	}
	if gotAfterUpdate.UploadBytes != 100 || gotAfterUpdate.DownloadBytes != 200 || gotAfterUpdate.TotalBytes != 1000 || gotAfterUpdate.LastSyncStatus != "ok" {
		t.Fatalf("UpdateClashSubscription unexpectedly overwrote sync meta: %+v", gotAfterUpdate)
	}
	if !slices.Equal(gotAfterUpdate.HeaderKeys, []string{"X-Api-Key"}) {
		t.Fatalf("unexpected updated header keys: %+v", gotAfterUpdate.HeaderKeys)
	}

	// Live NodeCount and AvailableCount ignore removed nodes and count only available=1.
	n1 := &domain.ClashNode{StableKey: "k1", Name: "N1", Protocol: "ss", Server: "1.1.1.1", Port: 8388}
	n2 := &domain.ClashNode{StableKey: "k2", Name: "N2", Protocol: "ss", Server: "2.2.2.2", Port: 8388}
	n3 := &domain.ClashNode{StableKey: "k3", Name: "N3", Protocol: "ss", Server: "3.3.3.3", Port: 8388}
	if _, _, _, err := st.SyncClashNodes(ctx, subNever.ID, alice.ID, []*domain.ClashNode{n1, n2, n3}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateClashNodeTestResult(ctx, n1.ID, domain.ClashNodeTestResult{Available: true, LatencyMS: 50, TestedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateClashNodeTestResult(ctx, n2.ID, domain.ClashNodeTestResult{Available: false, ErrorMsg: "timeout", TestedAt: now}); err != nil {
		t.Fatal(err)
	}
	// Mark n3 removed by omitting it from sync.
	if _, _, rem, err := st.SyncClashNodes(ctx, subNever.ID, alice.ID, []*domain.ClashNode{n1, n2}); err != nil || rem != 1 {
		t.Fatalf("expected 1 removed, got rem=%d err=%v", rem, err)
	}
	gotSubNever, err := st.GetClashSubscription(ctx, subNever.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gotSubNever.NodeCount != 2 || gotSubNever.AvailableCount != 1 {
		t.Fatalf("expected node_count=2 available_count=1, got %d / %d", gotSubNever.NodeCount, gotSubNever.AvailableCount)
	}

	// Delete subscription cascades nodes.
	if err := st.DeleteClashSubscription(ctx, subNever.ID); err != nil {
		t.Fatalf("DeleteClashSubscription failed: %v", err)
	}
	if _, err := st.GetClashSubscription(ctx, subNever.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
	if _, err := st.GetClashNode(ctx, n1.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected cascaded node delete, got %v", err)
	}
}

func TestClashSyncLifecycleAndTestResults(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	owner := mustUser(t, st, "sync_ops", domain.RoleOperator)

	sub := &domain.ClashSubscription{
		OwnerID: owner.ID,
		Name:    "Lifecycle Sub",
	}
	if err := st.CreateClashSubscription(ctx, sub); err != nil {
		t.Fatal(err)
	}
	mon := &domain.Monitor{
		OwnerID: owner.ID,
		Name:    "Linked Proxy Monitor",
		Type:    domain.TypeClashProxy,
		Enabled: true,
	}
	if err := st.CreateMonitor(ctx, mon); err != nil {
		t.Fatal(err)
	}

	// 1. Add two nodes (plus verify duplicate stable_key in same batch is deduped safely).
	nodeA := &domain.ClashNode{
		StableKey: "stable-a",
		Name:      "SG-01",
		Protocol:  "vless",
		Server:    "sg1.example.com",
		Port:      443,
		UDP:       false,
		Config:    json.RawMessage(`{"type":"vless","uuid":"u1"}`),
	}
	nodeADup := &domain.ClashNode{
		StableKey: "stable-a",
		Name:      "SG-01-DUP",
		Protocol:  "vless",
		Server:    "sg1.example.com",
		Port:      443,
		Config:    json.RawMessage(`{"type":"vless","uuid":"u1"}`),
	}
	nodeB := &domain.ClashNode{
		StableKey: "stable-b",
		Name:      "JP-01",
		Protocol:  "vmess",
		Server:    "jp1.example.com",
		Port:      8443,
		UDP:       true,
		Config:    json.RawMessage(`{"type":"vmess","uuid":"u2"}`),
	}
	added, updated, removed, err := st.SyncClashNodes(ctx, sub.ID, owner.ID, []*domain.ClashNode{nodeA, nodeADup, nodeB})
	if err != nil {
		t.Fatalf("initial SyncClashNodes failed: %v", err)
	}
	if added != 2 || updated != 0 || removed != 0 {
		t.Fatalf("expected 2/0/0, got %d/%d/%d", added, updated, removed)
	}
	origAID := nodeA.ID

	// Link monitor to nodeA and verify linking invalid monitor fails with ErrNotFound.
	if err := st.LinkClashNodeMonitor(ctx, origAID, "nonexistent-monitor-id"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for nonexistent monitor link, got %v", err)
	}
	if err := st.LinkClashNodeMonitor(ctx, origAID, mon.ID); err != nil {
		t.Fatalf("LinkClashNodeMonitor failed: %v", err)
	}

	// Record full test result (latency + speed).
	t1 := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Millisecond)
	if err := st.UpdateClashNodeTestResult(ctx, origAID, domain.ClashNodeTestResult{
		Available:      true,
		LatencyMS:      42.5,
		StatusCode:     204,
		ExitIP:         "1.2.3.4",
		SpeedMbps:      128.4,
		SpeedBytes:     10485760,
		SpeedDurationS: 0.65,
		TestedAt:       t1,
	}); err != nil {
		t.Fatalf("UpdateClashNodeTestResult(full) failed: %v", err)
	}

	// Latency-only update must preserve previous speed metrics and last_speed_at!
	t2 := t1.Add(5 * time.Minute)
	if err := st.UpdateClashNodeTestResult(ctx, origAID, domain.ClashNodeTestResult{
		Available:  true,
		LatencyMS:  38.0,
		StatusCode: 204,
		ExitIP:     "1.2.3.5",
		ErrorMsg:   "",
		TestedAt:   t2,
	}); err != nil {
		t.Fatalf("UpdateClashNodeTestResult(latency-only) failed: %v", err)
	}
	gotA, err := st.GetClashNode(ctx, origAID)
	if err != nil {
		t.Fatal(err)
	}
	if gotA.LatencyMS != 38.0 || gotA.ExitIP != "1.2.3.5" || gotA.LastTestAt == nil || !gotA.LastTestAt.Equal(t2) {
		t.Fatalf("unexpected latency update: %+v", gotA)
	}
	if gotA.SpeedMbps != 128.4 || gotA.SpeedBytes != 10485760 || gotA.SpeedDurationS != 0.65 || gotA.LastSpeedAt == nil || !gotA.LastSpeedAt.Equal(t1) {
		t.Fatalf("latency-only update clobbered prior speed metrics: %+v", gotA)
	}

	// 2. Sync update: rename/reconfig nodeA, keep nodeB -> preserves ID, monitor_id, and metrics.
	nodeAUpdated := &domain.ClashNode{
		StableKey: "stable-a",
		Name:      "SG-01 Renamed",
		Protocol:  "vless",
		Server:    "sg1-new.example.com",
		Port:      9443,
		UDP:       true,
		Config:    json.RawMessage(`{"type":"vless","uuid":"u1-rotated"}`),
	}
	added, updated, removed, err = st.SyncClashNodes(ctx, sub.ID, owner.ID, []*domain.ClashNode{nodeAUpdated, nodeB})
	if err != nil {
		t.Fatalf("update SyncClashNodes failed: %v", err)
	}
	if added != 0 || updated != 2 || removed != 0 {
		t.Fatalf("expected 0/2/0, got %d/%d/%d", added, updated, removed)
	}
	if nodeAUpdated.ID != origAID {
		t.Fatalf("expected preserved ID %s, got %s", origAID, nodeAUpdated.ID)
	}
	gotA, err = st.GetClashNode(ctx, origAID)
	if err != nil {
		t.Fatal(err)
	}
	if gotA.Name != "SG-01 Renamed" || gotA.Server != "sg1-new.example.com" || gotA.Port != 9443 || !gotA.UDP {
		t.Fatalf("node config not updated: %+v", gotA)
	}
	if !strings.Contains(string(gotA.Config), "u1-rotated") {
		t.Fatalf("encrypted config not updated: %s", string(gotA.Config))
	}
	if gotA.MonitorID != mon.ID || gotA.Available == nil || !*gotA.Available || gotA.LatencyMS != 38.0 || gotA.SpeedMbps != 128.4 {
		t.Fatalf("update sync failed to preserve link/metrics: %+v", gotA)
	}

	// 3. Mark removed: omit nodeA from sync -> removed=1, monitor_id kept visible.
	added, updated, removed, err = st.SyncClashNodes(ctx, sub.ID, owner.ID, []*domain.ClashNode{nodeB})
	if err != nil {
		t.Fatalf("remove SyncClashNodes failed: %v", err)
	}
	if added != 0 || updated != 1 || removed != 1 {
		t.Fatalf("expected 0/1/1, got %d/%d/%d", added, updated, removed)
	}
	activeNodes, err := st.ListClashNodes(ctx, store.ClashNodeFilter{SubscriptionID: sub.ID})
	if err != nil || len(activeNodes) != 1 || activeNodes[0].ID != nodeB.ID {
		t.Fatalf("expected only nodeB in active list, got %+v err=%v", activeNodes, err)
	}
	allNodes, err := st.ListClashNodes(ctx, store.ClashNodeFilter{SubscriptionID: sub.ID, IncludeRemoved: true})
	if err != nil || len(allNodes) != 2 {
		t.Fatalf("expected 2 nodes with IncludeRemoved, got %+v err=%v", allNodes, err)
	}
	gotA, err = st.GetClashNode(ctx, origAID)
	if err != nil {
		t.Fatal(err)
	}
	if !gotA.Removed || gotA.MonitorID != mon.ID {
		t.Fatalf("expected removed=true with preserved monitor_id, got %+v", gotA)
	}

	// Subsequent sync while nodeA is still missing does NOT re-count it as removed.
	_, _, removed, err = st.SyncClashNodes(ctx, sub.ID, owner.ID, []*domain.ClashNode{nodeB})
	if err != nil || removed != 0 {
		t.Fatalf("expected removed=0 on repeated omission, got %d err=%v", removed, err)
	}

	// 4. Re-add nodeA -> clears removed=0 and preserves ID, monitor_id, and prior metrics.
	nodeAReAdded := &domain.ClashNode{
		StableKey: "stable-a",
		Name:      "SG-01 Restored",
		Protocol:  "vless",
		Server:    "sg1-restored.example.com",
		Port:      443,
		UDP:       true,
		Config:    json.RawMessage(`{"type":"vless","uuid":"u1-restored"}`),
	}
	added, updated, removed, err = st.SyncClashNodes(ctx, sub.ID, owner.ID, []*domain.ClashNode{nodeAReAdded, nodeB})
	if err != nil {
		t.Fatalf("re-add SyncClashNodes failed: %v", err)
	}
	if added != 0 || updated != 2 || removed != 0 {
		t.Fatalf("expected 0/2/0 on re-add, got %d/%d/%d", added, updated, removed)
	}
	gotA, err = st.GetClashNode(ctx, origAID)
	if err != nil {
		t.Fatal(err)
	}
	if gotA.Removed || gotA.ID != origAID || gotA.MonitorID != mon.ID || gotA.SpeedMbps != 128.4 || gotA.LatencyMS != 38.0 {
		t.Fatalf("unexpected node state after re-add: %+v", gotA)
	}

	// Explicit unlink clears monitor_id, and DeleteClashNode removes the node.
	if err := st.LinkClashNodeMonitor(ctx, origAID, ""); err != nil {
		t.Fatalf("unlink monitor failed: %v", err)
	}
	gotA, err = st.GetClashNode(ctx, origAID)
	if err != nil || gotA.MonitorID != "" {
		t.Fatalf("expected empty monitor_id after unlink, got %+v err=%v", gotA, err)
	}
	if err := st.DeleteClashNode(ctx, origAID); err != nil {
		t.Fatalf("DeleteClashNode failed: %v", err)
	}
	if err := st.DeleteClashNode(ctx, origAID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound deleting missing node, got %v", err)
	}
}

func TestClashNodeOwnerIsolationAndFilters(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	alice := mustUser(t, st, "alice_filter", domain.RoleOperator)
	bob := mustUser(t, st, "bob_filter", domain.RoleOperator)

	subA := &domain.ClashSubscription{OwnerID: alice.ID, Name: "Alice Sub"}
	subB := &domain.ClashSubscription{OwnerID: bob.ID, Name: "Bob Sub"}
	if err := st.CreateClashSubscription(ctx, subA); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateClashSubscription(ctx, subB); err != nil {
		t.Fatal(err)
	}

	a1 := &domain.ClashNode{StableKey: "a1", Name: "HK_Premium 01", Protocol: "trojan", Server: "hk.alice.example", Port: 443}
	a2 := &domain.ClashNode{StableKey: "a2", Name: "US West 02", Protocol: "hysteria2", Server: "us.alice.example", Port: 8443}
	a3 := &domain.ClashNode{StableKey: "a3", Name: "JP Untested", Protocol: "trojan", Server: "jp.alice.example", Port: 443}
	b1 := &domain.ClashNode{StableKey: "b1", Name: "HK_Bob 01", Protocol: "trojan", Server: "hk.bob.example", Port: 443}
	if _, _, _, err := st.SyncClashNodes(ctx, subA.ID, alice.ID, []*domain.ClashNode{a1, a2, a3}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := st.SyncClashNodes(ctx, subB.ID, bob.ID, []*domain.ClashNode{b1}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	if err := st.UpdateClashNodeTestResult(ctx, a1.ID, domain.ClashNodeTestResult{Available: true, LatencyMS: 20, TestedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateClashNodeTestResult(ctx, a2.ID, domain.ClashNodeTestResult{Available: false, ErrorMsg: "refused", TestedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateClashNodeTestResult(ctx, b1.ID, domain.ClashNodeTestResult{Available: true, LatencyMS: 30, TestedAt: now}); err != nil {
		t.Fatal(err)
	}

	// Owner isolation.
	aliceNodes, err := st.ListClashNodes(ctx, store.ClashNodeFilter{OwnerID: alice.ID})
	if err != nil || len(aliceNodes) != 3 {
		t.Fatalf("expected 3 alice nodes, got %d err=%v", len(aliceNodes), err)
	}
	bobNodes, err := st.ListClashNodes(ctx, store.ClashNodeFilter{OwnerID: bob.ID})
	if err != nil || len(bobNodes) != 1 || bobNodes[0].ID != b1.ID {
		t.Fatalf("expected only b1 for bob, got %+v err=%v", bobNodes, err)
	}

	// Protocol filter (case-insensitive).
	trojanNodes, err := st.ListClashNodes(ctx, store.ClashNodeFilter{OwnerID: alice.ID, Protocol: "TROJAN"})
	if err != nil || len(trojanNodes) != 2 {
		t.Fatalf("expected 2 alice trojan nodes, got %+v err=%v", trojanNodes, err)
	}

	// Availability filter distinguishes true, false, and untested NULL.
	availTrue := true
	availFalse := false
	upNodes, err := st.ListClashNodes(ctx, store.ClashNodeFilter{OwnerID: alice.ID, Available: &availTrue})
	if err != nil || len(upNodes) != 1 || upNodes[0].ID != a1.ID {
		t.Fatalf("expected only a1 available=true, got %+v err=%v", upNodes, err)
	}
	downNodes, err := st.ListClashNodes(ctx, store.ClashNodeFilter{OwnerID: alice.ID, Available: &availFalse})
	if err != nil || len(downNodes) != 1 || downNodes[0].ID != a2.ID {
		t.Fatalf("expected only a2 available=false, got %+v err=%v", downNodes, err)
	}

	// Query filter escapes SQL LIKE wildcards (`_` matches literal underscore only).
	qNodes, err := st.ListClashNodes(ctx, store.ClashNodeFilter{OwnerID: alice.ID, Query: "hk_pre"})
	if err != nil || len(qNodes) != 1 || qNodes[0].ID != a1.ID {
		t.Fatalf("expected only a1 for query hk_pre, got %+v err=%v", qNodes, err)
	}
	qNoWild, err := st.ListClashNodes(ctx, store.ClashNodeFilter{OwnerID: alice.ID, Query: "hk%pre"})
	if err != nil || len(qNoWild) != 0 {
		t.Fatalf("expected literal %% escape to return 0 rows, got %+v err=%v", qNoWild, err)
	}

	// Query matches server and protocol too.
	qServer, err := st.ListClashNodes(ctx, store.ClashNodeFilter{OwnerID: alice.ID, Query: "us.alice"})
	if err != nil || len(qServer) != 1 || qServer[0].ID != a2.ID {
		t.Fatalf("expected only a2 for server query, got %+v err=%v", qServer, err)
	}

	// Empty filter returns all active nodes (admin).
	allNodes, err := st.ListClashNodes(ctx, store.ClashNodeFilter{})
	if err != nil || len(allNodes) != 4 {
		t.Fatalf("expected 4 total nodes, got %d err=%v", len(allNodes), err)
	}

	// SyncClashNodes returns ErrNotFound for unknown subscription.
	if _, _, _, err := st.SyncClashNodes(ctx, "missing-sub", alice.ID, nil); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing subscription, got %v", err)
	}
}
