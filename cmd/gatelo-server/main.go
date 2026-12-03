// Command gatelo-server is the Gatelo server.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"gatelo/internal/server"
	"gatelo/internal/store"
	"gatelo/internal/version"
	"gatelo/web"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(log); err != nil {
		log.Error("fatal", "error", err)
		os.Exit(1)
	}
}

// drainDelay lets load balancers observe /readyz=503 before connections close.
const drainDelay = 3 * time.Second

func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
}

func run(log *slog.Logger) error {
	cfg, err := server.LoadConfig(os.Getenv)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	applied, err := store.Migrate(ctx, pool)
	if err != nil {
		return err
	}
	log.Info("migrations complete", "applied", applied)

	parts, err := store.EnsurePartitions(ctx, pool)
	if err != nil {
		return err
	}
	log.Info("partitions ensured", "created", parts.Created)
	for tbl, n := range parts.Overflow {
		log.Warn("rows in DEFAULT partition; create the missing partitions", "table", tbl, "rows", n, "warnings", parts.Warnings())
	}

	ui, err := web.DistFS()
	if err != nil {
		log.Warn("embedded UI unavailable", "error", err)
		ui = nil
	}
	handler := server.New(pool, ui)
	srv := newHTTPServer(cfg.Listen, handler)
	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", cfg.Listen, "version", version.Version)
		errc <- srv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down: draining")
	handler.BeginDrain()
	time.Sleep(drainDelay)
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
