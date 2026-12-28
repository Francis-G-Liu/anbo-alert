package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"anbo-alert/internal/api"
	"anbo-alert/internal/auth"
	"anbo-alert/internal/config"
	"anbo-alert/internal/crypto"
	"anbo-alert/internal/events"
	"anbo-alert/internal/notify/bark"
	"anbo-alert/internal/notify/dispatcher"
	"anbo-alert/internal/probe"
	"anbo-alert/internal/scheduler"
	"anbo-alert/internal/service"
	"anbo-alert/internal/store"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := config.Load()
	if err != nil {
		logger.Error("failed to load config", "err", err)
		os.Exit(1)
	}

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		logger.Error("failed to create data dir", "dir", cfg.DataDir, "err", err)
		os.Exit(1)
	}

	masterKey, generatedMaster, err := crypto.LoadOrCreateMasterKey(cfg.MasterKeyBase64, cfg.MasterKeyFile)
	if err != nil {
		logger.Error("failed to load master key", "err", err)
		os.Exit(1)
	}
	if generatedMaster {
		logger.Warn("generated new master encryption key; back up this file immediately", "path", cfg.MasterKeyFile)
	}
	box, err := crypto.NewBox(masterKey)
	if err != nil {
		logger.Error("failed to init encryption box", "err", err)
		os.Exit(1)
	}

	jwtSecret := cfg.JWTSecret
	if jwtSecret == "" {
		jwtKeyPath := filepath.Join(cfg.DataDir, ".jwt.secret")
		raw, err := os.ReadFile(jwtKeyPath)
		if err == nil && len(raw) >= 32 {
			jwtSecret = string(raw)
		} else {
			jwtSecret, err = crypto.RandomToken(48)
			if err != nil {
				logger.Error("failed to generate JWT secret", "err", err)
				os.Exit(1)
			}
			if err := os.WriteFile(jwtKeyPath, []byte(jwtSecret), 0o600); err != nil {
				logger.Warn("failed to persist generated JWT secret; tokens will invalidate on restart", "err", err)
			} else {
				logger.Warn("generated new JWT secret file", "path", jwtKeyPath)
			}
		}
	}

	authMgr, err := auth.NewManager(jwtSecret, cfg.AccessTokenTTL)
	if err != nil {
		logger.Error("failed to init auth manager", "err", err)
		os.Exit(1)
	}

	st, err := store.Open(cfg.DBPath, box)
	if err != nil {
		logger.Error("failed to open sqlite store", "path", cfg.DBPath, "err", err)
		os.Exit(1)
	}
	defer func() {
		_ = st.CheckpointWAL(context.Background())
		_ = st.Close()
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	genPass, err := auth.EnsureBootstrapAdmin(
		ctx,
		st,
		cfg.BootstrapAdminUsername,
		cfg.BootstrapAdminEmail,
		cfg.BootstrapAdminPassword,
		cfg.DefaultTimezone,
	)
	if err != nil {
		logger.Error("failed to bootstrap admin account", "err", err)
		os.Exit(1)
	}
	if genPass != "" {
		fmt.Println("===================================================================")
		fmt.Println("  Anbo Alert - Initial Administrator Account Created")
		fmt.Printf("  Username: %s\n", cfg.BootstrapAdminUsername)
		fmt.Printf("  Password: %s\n", genPass)
		fmt.Println("  Please log in and change this password immediately!")
		fmt.Println("===================================================================")
	}

	registry := probe.NewRegistry(probe.Options{
		DefaultTimeout:   cfg.DefaultTimeout,
		AllowPrivateIPs:  cfg.AllowPrivateIPs,
		BlockMetadataIPs: cfg.BlockMetadataIPs,
		EnableDocker:     cfg.EnableDockerProbe,
	})
	icmpAvail, icmpReason := registry.ICMPCapability()
	logger.Info("probe registry initialized",
		"protocols", len(registry.Catalog()),
		"icmp_available", icmpAvail,
		"icmp_reason", icmpReason,
		"docker_enabled", cfg.EnableDockerProbe,
	)

	hub := events.NewHub(events.DefaultBufferSize)
	defer hub.Close()

	barkClient := bark.NewClient()
	dispStore := service.NewDispatcherStoreAdapter(st)
	disp := dispatcher.New(dispStore, barkClient, dispatcher.Options{
		Workers:             cfg.NotifyWorkers,
		MaxAttempts:         cfg.NotifyMaxRetries + 1,
		BaseURL:             cfg.PublicBaseURL,
		DeepLinkScheme:      "anboalert://",
		Authorize:           service.AuthorizeRuleOwner(st),
		OnNotificationEvent: hub.Publish,
	})
	disp.Start(ctx)

	schedStore := service.NewSchedulerStoreAdapter(st)
	emitter := service.NewAlertEmitterAdapter(disp, st)
	sched := scheduler.New(schedStore, registry, hub, emitter, scheduler.Config{
		MaxConcurrency:      cfg.MaxConcurrentProbes,
		CleanupInterval:     time.Duration(cfg.CleanupIntervalMinutes) * time.Minute,
		RawRetentionDays:    cfg.RawRetentionDays,
		HourlyRetentionDays: cfg.HourlyRollupDays,
		DailyRetentionDays:  cfg.DailyRollupDays,
		Logger:              logger,
	})
	if err := sched.Start(ctx); err != nil {
		logger.Error("failed to start scheduler", "err", err)
		os.Exit(1)
	}
	service.StartClashAutoSync(ctx, st, hub, logger, cfg.AllowPrivateIPs, cfg.BlockMetadataIPs, time.Minute)

	srv := api.NewServer(cfg, st, authMgr, registry, hub, barkClient, disp, sched)
	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Router(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // SSE long-lived connections require disabled WriteTimeout
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("Anbo Alert server listening",
			"addr", cfg.ListenAddr,
			"public_base_url", cfg.PublicBaseURL,
			"version", cfg.AppVersion,
		)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received, draining components...")
	case err := <-errCh:
		logger.Error("http server error", "err", err)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	sched.Stop()
	disp.Stop()
	logger.Info("Anbo Alert stopped cleanly")
}
