package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nwverse/graft/internal/model"
	"github.com/nwverse/graft/internal/server"
	"github.com/nwverse/graft/internal/shadow"
	"github.com/nwverse/graft/internal/store"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "hook" {
		os.Exit(server.RunHookCLI(os.Args[1:]))
	}

	listen := flag.String("listen", "127.0.0.1:8420", "HTTP listen address")
	dataDir := flag.String("data-dir", "", "directory for bare repos, state, and CAS artifacts (required)")
	shadowInterval := flag.Duration("shadow-interval", 0, "optional background shadow sync interval (e.g. 5m)")
	shadowDepth := flag.Int("shadow-depth", 50, "shallow fetch depth for background shadow sync (0 = full)")
	shadowMaxPRs := flag.Int("shadow-max-prs", 30, "max open PRs to shadow-evaluate per repo")
	flag.Parse()

	if *dataDir == "" {
		log.Fatal("--data-dir is required (store shadow repos on a data disk, never inside the source tree)")
	}

	st, err := store.Open(*dataDir)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	srv, err := server.New(st, "")
	if err != nil {
		log.Fatalf("init server: %v", err)
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("listen %s: %v", *listen, err)
	}
	srv.SetBaseURL("http://" + ln.Addr().String())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *shadowInterval > 0 {
		go runShadowLoop(ctx, srv, *shadowInterval, shadow.SyncOptions{
			ShallowDepth: *shadowDepth,
			MaxPRs:       *shadowMaxPRs,
		})
	}

	httpSrv := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()

	fmt.Fprintf(os.Stderr, "graftd listening on http://%s (data=%s)\n", ln.Addr().String(), *dataDir)
	if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve: %v", err)
	}
}

func runShadowLoop(ctx context.Context, srv *server.Server, interval time.Duration, opts shadow.SyncOptions) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, cfg := range srv.Store.ListRepos() {
				if cfg.Mode == model.ModePrimary || cfg.UpstreamURL == "" {
					continue
				}
				syncCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
				st, err := srv.Shadow.Sync(syncCtx, cfg.Owner, cfg.Name, opts)
				cancel()
				if err != nil {
					log.Printf("shadow sync %s failed: %v", cfg.FullName(), err)
				} else {
					log.Printf("shadow sync %s ok: refs=%d (hidden=%d) prs=%d clean=%d conflict=%d overlaps=%d train_clean=%d/%d",
						cfg.FullName(), st.UpstreamRefCount, st.HiddenRefCount, st.OpenPRCount,
						st.CleanPRCount, st.ConflictPRCount, st.OverlapPairCount, st.TrainCleanCount, st.TrainCleanCount+st.TrainBlockedCount)
				}
			}
		}
	}
}
