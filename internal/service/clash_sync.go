package service

import (
	"context"
	"log/slog"
	"time"

	"anbo-alert/internal/clash"
	"anbo-alert/internal/domain"
	"anbo-alert/internal/events"
	"anbo-alert/internal/store"
)

// StartClashAutoSync periodically refreshes enabled URL-based Clash subscriptions whose sync_interval_min elapsed.
func StartClashAutoSync(
	ctx context.Context,
	st *store.Store,
	hub *events.Hub,
	logger *slog.Logger,
	allowPrivateIPs, blockMetadataIPs bool,
	tickInterval time.Duration,
) {
	if tickInterval <= 0 {
		tickInterval = time.Minute
	}
	go func() {
		ticker := time.NewTicker(tickInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				subs, err := st.ListDueAutoSyncSubscriptions(ctx, now.UTC())
				if err != nil {
					if logger != nil {
						logger.Warn("clash auto-sync query failed", "err", err)
					}
					continue
				}
				for _, sub := range subs {
					if ctx.Err() != nil {
						return
					}
					parsed, err := clash.FetchSubscription(
						ctx, sub.URL, sub.UserAgent, sub.Headers,
						allowPrivateIPs, blockMetadataIPs, 20*time.Second,
					)
					if err != nil {
						_ = st.UpdateClashSubscriptionSyncMeta(ctx, sub.ID, sub.UploadBytes, sub.DownloadBytes, sub.TotalBytes, sub.ExpireAt, "failed", err.Error(), now.UTC())
						continue
					}
					nodes := make([]*domain.ClashNode, 0, len(parsed.Proxies))
					for _, p := range parsed.Proxies {
						nodes = append(nodes, &domain.ClashNode{
							OwnerID:        sub.OwnerID,
							SubscriptionID: sub.ID,
							StableKey:      p.StableKey,
							Name:           p.Name,
							Protocol:       p.Protocol,
							Server:         p.Server,
							Port:           p.Port,
							UDP:            p.UDP,
							Config:         p.RawJSON,
						})
					}
					added, updated, removed, err := st.SyncClashNodes(ctx, sub.ID, sub.OwnerID, nodes)
					if err != nil {
						_ = st.UpdateClashSubscriptionSyncMeta(ctx, sub.ID, sub.UploadBytes, sub.DownloadBytes, sub.TotalBytes, sub.ExpireAt, "failed", err.Error(), now.UTC())
						continue
					}
					_ = st.UpdateClashSubscriptionSyncMeta(ctx, sub.ID, parsed.UploadBytes, parsed.DownloadBytes, parsed.TotalBytes, parsed.ExpireAt, "ok", "", now.UTC())
					if hub != nil {
						hub.Publish(domain.SSEEvent{
							Type:    "clash.subscription_synced",
							OwnerID: sub.OwnerID,
							Payload: map[string]any{"subscription_id": sub.ID, "added": added, "updated": updated, "removed": removed, "auto": true},
						})
					}
				}
			}
		}
	}()
}
