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

	"github.com/nwverse/graft/internal/controlplane"
	"github.com/nwverse/graft/internal/dataplane"
	"github.com/nwverse/graft/internal/model"
	"github.com/nwverse/graft/internal/store"
	"github.com/nwverse/graft/internal/wire"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "hook":
			os.Exit(dataplane.RunHookCLI(os.Args[1:]))
		case "httpd-compat":
			os.Exit(dataplane.RunHTTPDCompat(os.Args[2:]))
		}
	}

	roleFlag := flag.String("role", string(model.RoleAllInOne), "process role: all-in-one | control-plane | data-plane")
	listen := flag.String("listen", "127.0.0.1:8420", "HTTP listen address")
	dataDir := flag.String("data-dir", "", "directory for CP metadata and/or DP ODB & artifacts (required)")
	dpURL := flag.String("dp-url", "", "remote Data Plane base URL (required for --role control-plane)")
	cpURL := flag.String("cp-url", "", "remote Control Plane base URL (required for --role data-plane)")
	internalToken := flag.String("internal-token", os.Getenv("GRAFT_INTERNAL_TOKEN"), "shared secret for CP <-> DP RPC")
	shadowInterval := flag.Duration("shadow-interval", 0, "optional background shadow sync interval (CP / all-in-one)")
	shadowOnStart := flag.Bool("shadow-sync-on-start", true, "run initial background shadow sync immediately on startup when --shadow-interval > 0")
	shadowDepth := flag.Int("shadow-depth", 300, "shallow fetch depth for background shadow sync (0 = full)")
	shadowMaxPRs := flag.Int("shadow-max-prs", 30, "max open PRs to shadow-evaluate per repo")
	maintInterval := flag.Duration("maintenance-interval", 30*time.Minute, "background ODB geometric repack & CAS GC interval (0 to disable)")
	artifactTTL := flag.Duration("artifact-ttl", 7*24*time.Hour, "CAS artifact retention TTL for background maintenance (0 to keep forever)")
	flag.Parse()

	role := model.NodeRole(*roleFlag)
	if !role.Valid() {
		log.Fatalf("invalid --role %q (want all-in-one|control-plane|data-plane)", *roleFlag)
	}
	if *dataDir == "" {
		log.Fatal("--data-dir is required (store shadow repos on a data disk, never inside the source tree)")
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("listen %s: %v", *listen, err)
	}
	selfURL := "http://" + ln.Addr().String()

	var handler http.Handler
	var cp *controlplane.ControlPlane

	switch role {
	case model.RoleAllInOne:
		st, err := store.Open(*dataDir)
		if err != nil {
			log.Fatalf("open cp store: %v", err)
		}
		dp, err := dataplane.New(*dataDir, "", *internalToken, nil)
		if err != nil {
			log.Fatalf("init data plane: %v", err)
		}
		dp.SetBaseURL(selfURL)
		cp = controlplane.New(st, dp, *internalToken, dp)
		dp.SetControlPlane(cp)
		for _, cfg := range st.ListRepos() {
			_ = dp.EnsureRepo(context.Background(), wire.EnsureRepoRequest{
				Owner: cfg.Owner, Name: cfg.Name, DefaultBranch: cfg.DefaultBranch, BundleURI: cfg.BundleURI,
			})
		}
		handler = cp

	case model.RoleControlPlane:
		if *dpURL == "" {
			log.Fatal("--dp-url is required in control-plane role")
		}
		st, err := store.Open(*dataDir)
		if err != nil {
			log.Fatalf("open cp store: %v", err)
		}
		dpClient := dataplane.NewRemoteClient(*dpURL, *internalToken)
		cp = controlplane.New(st, dpClient, *internalToken, nil)
		handler = cp

	case model.RoleDataPlane:
		if *cpURL == "" {
			log.Fatal("--cp-url is required in data-plane role")
		}
		cpClient := controlplane.NewRemoteClient(*cpURL, *internalToken)
		dp, err := dataplane.New(*dataDir, "", *internalToken, cpClient)
		if err != nil {
			log.Fatalf("init data plane: %v", err)
		}
		dp.SetBaseURL(selfURL)
		handler = dp
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if cp != nil && *shadowInterval > 0 {
		go runShadowLoop(ctx, cp, *shadowInterval, *shadowOnStart, controlplane.ShadowSyncOptions{
			ShallowDepth: *shadowDepth,
			MaxPRs:       *shadowMaxPRs,
		})
	}
	if cp != nil && *maintInterval > 0 {
		go runMaintenanceLoop(ctx, cp, *maintInterval, int64((*artifactTTL).Seconds()))
	}

	httpSrv := &http.Server{Handler: handler, ReadHeaderTimeout: 15 * time.Second}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()

	fmt.Fprintf(os.Stderr, "graftd (%s) listening on %s (data=%s)\n", role, selfURL, *dataDir)
	if err := httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve: %v", err)
	}
}

func runShadowLoop(ctx context.Context, cp *controlplane.ControlPlane, interval time.Duration, runOnStart bool, opts controlplane.ShadowSyncOptions) {
	runOnce := func() {
		for _, cfg := range cp.Store.ListRepos() {
			if ctx.Err() != nil {
				return
			}
			if cfg.Mode == model.ModePrimary || cfg.UpstreamURL == "" {
				continue
			}
			syncCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			st, err := cp.ShadowSync(syncCtx, cfg.Owner, cfg.Name, opts)
			cancel()
			if err != nil {
				log.Printf("shadow sync %s failed: %v", cfg.FullName(), err)
			} else {
				log.Printf("shadow sync %s ok: refs=%d (hidden=%d pruned_prs=%d etag=%v) prs=%d clean=%d conflict=%d overlaps=%d train_clean=%d/%d",
					cfg.FullName(), st.UpstreamRefCount, st.HiddenRefCount, st.PrunedPRRefs, st.ETagHit, st.OpenPRCount,
					st.CleanPRCount, st.ConflictPRCount, st.OverlapPairCount, st.TrainCleanCount, st.TrainCleanCount+st.TrainBlockedCount)
			}
		}
	}
	if runOnStart {
		runOnce()
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOnce()
		}
	}
}

func runMaintenanceLoop(ctx context.Context, cp *controlplane.ControlPlane, interval time.Duration, artifactMaxAgeSec int64) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, cfg := range cp.Store.ListRepos() {
				if ctx.Err() != nil {
					return
				}
				mCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
				res, err := cp.MaintainRepo(mCtx, cfg.Owner, cfg.Name, artifactMaxAgeSec, true)
				cancel()
				if err != nil {
					log.Printf("maintenance %s failed: %v", cfg.FullName(), err)
				} else {
					log.Printf("maintenance %s ok: packs=%d->%d disk=%.1fMiB->%.1fMiB bundle=%.1fMiB artifacts_swept=%d duration=%dms",
						cfg.FullName(), res.PacksBefore, res.PacksAfter,
						float64(res.DiskBytesBefore)/1024/1024, float64(res.DiskBytesAfter)/1024/1024,
						float64(res.BundleBytes)/1024/1024, res.ArtifactsSwept, res.DurationMS)
				}
			}
		}
	}
}
