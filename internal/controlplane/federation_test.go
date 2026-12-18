package controlplane_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nwverse/graft/internal/controlplane"
	"github.com/nwverse/graft/internal/dataplane"
	"github.com/nwverse/graft/internal/federation"
	"github.com/nwverse/graft/internal/model"
	"github.com/nwverse/graft/internal/store"
	"github.com/nwverse/graft/internal/wire"
)

func postJSON(t *testing.T, baseURL, method, path string, body any, out any) int {
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		raw, err = json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
	}
	req, err := http.NewRequest(method, baseURL+path, strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func seedRepoWithDelegates(t *testing.T, gitURL string, delegates federation.DelegatesConfig) string {
	t.Helper()
	work := t.TempDir()
	mustGit(t, work, "init", "-b", "main")
	mustGit(t, work, "config", "user.name", "Init")
	mustGit(t, work, "config", "user.email", "init@nwverse.local")
	rawDel, err := json.MarshalIndent(delegates, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, work, "README.md", "base\n")
	writeFile(t, work, ".graft/delegates.json", string(rawDel)+"\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "init with trusted delegates")
	baseOID := strings.TrimSpace(mustGit(t, work, "rev-parse", "HEAD"))
	mustGit(t, work, "push", gitURL, "main:main")
	return baseOID
}

func mustKeyPair(t *testing.T) federation.KeyPair {
	t.Helper()
	kp, err := federation.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	return kp
}

func TestIssue14_PersistDataPlaneFencingEpochAcrossRestarts(t *testing.T) {
	dpDir := t.TempDir()
	exe, _ := os.Executable()

	dp1, err := dataplane.New(dpDir, exe, "tok", nil)
	if err != nil {
		t.Fatalf("dp1: %v", err)
	}
	if err := dp1.EnsureRepo(context.Background(), wire.EnsureRepoRequest{Owner: "nwverse", Name: "fence", DefaultBranch: "main"}); err != nil {
		t.Fatal(err)
	}
	// Advance persisted epoch to 7 via a real commit + UpdateRef.
	work := t.TempDir()
	mustGit(t, work, "init", "-b", "main")
	mustGit(t, work, "config", "user.name", "Dev")
	mustGit(t, work, "config", "user.email", "dev@nwverse.local")
	writeFile(t, work, "a.txt", "v1\n")
	mustGit(t, work, "add", ".")
	mustGit(t, work, "commit", "-m", "c1")
	oid := strings.TrimSpace(mustGit(t, work, "rev-parse", "HEAD"))
	mustGit(t, dp1.GitDir("nwverse", "fence"), "fetch", work, "refs/heads/main:refs/heads/main")

	if err := dp1.UpdateRef(context.Background(), wire.UpdateRefRequest{
		Owner: "nwverse", Name: "fence", Ref: "refs/heads/r1", NewOID: oid, FencingEpoch: 7,
	}); err != nil {
		t.Fatalf("UpdateRef epoch 7: %v", err)
	}

	// Simulate full Data Plane process restart by constructing a brand-new DataPlane on the same dpDir!
	dp2, err := dataplane.New(dpDir, exe, "tok", nil)
	if err != nil {
		t.Fatalf("dp2 restart: %v", err)
	}
	// Stale epoch 6 MUST be rejected after restart!
	if err := dp2.UpdateRef(context.Background(), wire.UpdateRefRequest{
		Owner: "nwverse", Name: "fence", Ref: "refs/heads/r2", NewOID: oid, FencingEpoch: 6,
	}); err == nil {
		t.Fatalf("expected stale epoch 6 to be rejected after DP restart")
	}
	// Monotonic epoch 8 MUST succeed!
	if err := dp2.UpdateRef(context.Background(), wire.UpdateRefRequest{
		Owner: "nwverse", Name: "fence", Ref: "refs/heads/r2", NewOID: oid, FencingEpoch: 8,
	}); err != nil {
		t.Fatalf("expected epoch 8 to succeed after restart: %v", err)
	}
}

func TestDecentralized_OfflineCOBConverge(t *testing.T) {
	nodeA := newSplitHarness(t)
	nodeB := newSplitHarness(t)

	kpA := mustKeyPair(t)
	kpB := mustKeyPair(t)
	delegates := federation.DelegatesConfig{
		Version:         1,
		Quorum:          1,
		SequencerPubKey: kpA.PubKeyHex(),
		Delegates: []federation.Delegate{
			{ID: "node-a", PubKey: kpA.PubKeyHex(), Roles: []string{"delegate", "sequencer", "attester"}},
			{ID: "node-b", PubKey: kpB.PubKeyHex(), Roles: []string{"delegate", "sequencer", "attester"}},
		},
	}
	nodeA.createRepo(model.RepoConfig{Owner: "nwverse", Name: "mesh", Mode: model.ModePrimary})
	nodeB.createRepo(model.RepoConfig{Owner: "nwverse", Name: "mesh", Mode: model.ModePrimary})

	baseOID := seedRepoWithDelegates(t, nodeA.gitRemote("nwverse", "mesh"), delegates)
	// Replicate initial base commit to Node B.
	mustGit(t, nodeB.dp.GitDir("nwverse", "mesh"), "fetch", nodeA.gitRemote("nwverse", "mesh"), "refs/heads/main:refs/heads/main")

	// Offline write 1 on Node A: signed Change COB.
	chgPayload, _ := json.Marshal(model.Change{
		ChangeID: "chg-offline-a", Title: "Offline Change A", TargetBranch: "main",
		BaseOID: baseOID, HeadOID: baseOID, State: model.ChangeOpen,
	})
	cobA := federation.SignedCOB{Kind: federation.COBChange, Repo: "nwverse/mesh", ID: "chg-offline-a", Seq: 1, AuthorID: "node-a", Payload: chgPayload}
	if err := federation.SignCOB(&cobA, kpA); err != nil {
		t.Fatal(err)
	}
	if code := postJSON(t, nodeA.cpHTTP.URL, http.MethodPost, "/api/v1/federation/repos/nwverse/mesh/cobs", cobA, nil); code != http.StatusCreated {
		t.Fatalf("nodeA record COB HTTP %d", code)
	}

	// Offline write 2 on Node B: signed Attestation COB.
	attPayload, _ := json.Marshal(model.Attestation{
		ID: "att-offline-b", CheckID: "spawn-gate", BaseOID: baseOID, HeadOID: baseOID, Verdict: model.VerdictPass,
	})
	cobB := federation.SignedCOB{Kind: federation.COBAttestation, Repo: "nwverse/mesh", ID: "att-offline-b", Seq: 1, AuthorID: "node-b", Payload: attPayload}
	if err := federation.SignCOB(&cobB, kpB); err != nil {
		t.Fatal(err)
	}
	if code := postJSON(t, nodeB.cpHTTP.URL, http.MethodPost, "/api/v1/federation/repos/nwverse/mesh/cobs", cobB, nil); code != http.StatusCreated {
		t.Fatalf("nodeB record COB HTTP %d", code)
	}

	// Bidirectional Git Smart HTTP /all/ COB sync -> both nodes MUST converge to the exact same StateDigest!
	var syncA, syncB wire.FederationSyncResponse
	if code := postJSON(t, nodeA.cpHTTP.URL, http.MethodPost, "/api/v1/federation/repos/nwverse/mesh/sync", map[string]string{
		"peer_git_url": nodeB.dpHTTP.URL + "/all/nwverse/mesh.git",
	}, &syncA); code != http.StatusOK {
		t.Fatalf("nodeA sync HTTP %d", code)
	}
	if code := postJSON(t, nodeB.cpHTTP.URL, http.MethodPost, "/api/v1/federation/repos/nwverse/mesh/sync", map[string]string{
		"peer_git_url": nodeA.dpHTTP.URL + "/all/nwverse/mesh.git",
	}, &syncB); code != http.StatusOK {
		t.Fatalf("nodeB sync HTTP %d", code)
	}
	if syncA.ValidCOBs != 2 || syncB.ValidCOBs != 2 || syncA.RejectedCOBs != 0 || syncB.RejectedCOBs != 0 {
		t.Fatalf("unexpected COB counts: A=%+v B=%+v", syncA, syncB)
	}
	if syncA.StateDigest == "" || syncA.StateDigest != syncB.StateDigest {
		t.Fatalf("CRDT divergence! digestA=%s digestB=%s", syncA.StateDigest, syncB.StateDigest)
	}
}

func TestDecentralized_LeaderFailoverZeroLoss(t *testing.T) {
	node := newSplitHarness(t)
	kp1, kp2, kp3 := mustKeyPair(t), mustKeyPair(t), mustKeyPair(t)
	delegates := federation.DelegatesConfig{
		Version:         1,
		Quorum:          2,
		SequencerPubKey: kp1.PubKeyHex(),
		Delegates: []federation.Delegate{
			{ID: "n252", PubKey: kp1.PubKeyHex(), Roles: []string{"delegate", "sequencer", "attester"}},
			{ID: "n199", PubKey: kp2.PubKeyHex(), Roles: []string{"delegate", "sequencer", "attester"}},
			{ID: "edge", PubKey: kp3.PubKeyHex(), Roles: []string{"delegate", "attester"}},
		},
	}
	node.createRepo(model.RepoConfig{Owner: "nwverse", Name: "failover", Mode: model.ModePrimary})
	baseOID := seedRepoWithDelegates(t, node.gitRemote("nwverse", "failover"), delegates)

	// Record a Change COB and Attestation COB on the original sequencer (Term 1).
	chgPayload, _ := json.Marshal(model.Change{
		ChangeID: "chg-keep-1", Title: "Must Survive Failover", TargetBranch: "main",
		BaseOID: baseOID, HeadOID: baseOID, State: model.ChangeQueued,
	})
	cob := federation.SignedCOB{Kind: federation.COBChange, Repo: "nwverse/failover", ID: "chg-keep-1", Seq: 1, AuthorID: "n252", Payload: chgPayload}
	_ = federation.SignCOB(&cob, kp1)
	if code := postJSON(t, node.cpHTTP.URL, http.MethodPost, "/api/v1/federation/repos/nwverse/failover/cobs", cob, nil); code != http.StatusCreated {
		t.Fatalf("record COB HTTP %d", code)
	}

	// Simulate original CP destruction: boot a brand-new ControlPlane with a completely empty store directory
	// pointing at the surviving DataPlane replica (which still has the Git ODB + refs/graft/cob/*)!
	freshCPDir := t.TempDir()
	freshStore, err := store.Open(freshCPDir)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = freshStore.CreateRepo(model.RepoConfig{Owner: "nwverse", Name: "failover", Mode: model.ModePrimary})
	standbyCP := controlplane.New(freshStore, dataplane.NewRemoteClient(node.dpHTTP.URL, node.token), node.token, nil)
	standbyHTTP := httptest.NewServer(standbyCP)
	defer standbyHTTP.Close()

	// 1-of-3 signature MUST be rejected (Quorum = 2)!
	badCert := federation.QuorumCert{
		Repo: "nwverse/failover", Term: 10, NodeID: "n199", BootID: "boot-2",
		LeaderPubKey: kp2.PubKeyHex(), IssuedAt: time.Now().UTC(),
	}
	federation.SignQuorumCert(&badCert, kp2)
	if code := postJSON(t, standbyHTTP.URL, http.MethodPost, "/api/v1/federation/repos/nwverse/failover/failover", badCert, nil); code != http.StatusForbidden {
		t.Fatalf("expected 1-of-3 failover rejected with 403, got %d", code)
	}

	// 2-of-3 QuorumCert (n199 + edge) MUST promote n199 to Term 10 AND reconstruct chg-keep-1 from refs/graft/cob/*!
	goodCert := badCert
	federation.SignQuorumCert(&goodCert, kp3)
	var foOut struct {
		Failover      wire.FailoverResponse       `json:"failover"`
		Reconstructed wire.FederationSyncResponse `json:"reconstructed"`
	}
	if code := postJSON(t, standbyHTTP.URL, http.MethodPost, "/api/v1/federation/repos/nwverse/failover/failover", goodCert, &foOut); code != http.StatusOK {
		t.Fatalf("expected 2-of-3 failover HTTP 200, got %d", code)
	}
	if foOut.Failover.PersistedTerm != 10 || foOut.Reconstructed.ProjectedChange != 1 {
		t.Fatalf("unexpected failover output: %+v", foOut)
	}
	changes, _ := freshStore.ListChanges("nwverse", "failover", "")
	if len(changes) != 1 || changes[0].ChangeID != "chg-keep-1" {
		t.Fatalf("expected chg-keep-1 recovered after CP wipe, got %+v", changes)
	}

	// Deposed old leader attempting a stale Term=5 write MUST be hard-rejected by DP fencing!
	if err := node.dp.UpdateRef(context.Background(), wire.UpdateRefRequest{
		Owner: "nwverse", Name: "failover", Ref: "refs/heads/stale-write", NewOID: baseOID, FencingEpoch: 5,
	}); err == nil {
		t.Fatalf("expected deposed leader stale Term=5 write to be rejected")
	}
}

func TestDecentralized_ForgedAttestationRejected(t *testing.T) {
	h := newSplitHarness(t)
	trustedKP := mustKeyPair(t)
	rogueKP := mustKeyPair(t)
	delegates := federation.DelegatesConfig{
		Version:         1,
		Quorum:          1,
		SequencerPubKey: trustedKP.PubKeyHex(),
		Delegates: []federation.Delegate{
			{ID: "orb-gate", PubKey: trustedKP.PubKeyHex(), Roles: []string{"delegate", "sequencer", "attester"}},
		},
	}
	h.createRepo(model.RepoConfig{Owner: "nwverse", Name: "verify", Mode: model.ModePrimary})
	baseOID := seedRepoWithDelegates(t, h.gitRemote("nwverse", "verify"), delegates)

	// 1) Unauthorized signer key MUST be rejected with 403.
	attPayload, _ := json.Marshal(model.Attestation{
		ID: "att-rogue", CheckID: "spawn-gate", BaseOID: baseOID, HeadOID: baseOID, Verdict: model.VerdictPass,
	})
	rogueCOB := federation.SignedCOB{Kind: federation.COBAttestation, Repo: "nwverse/verify", ID: "att-rogue", Seq: 1, Payload: attPayload}
	_ = federation.SignCOB(&rogueCOB, rogueKP)
	if code := postJSON(t, h.cpHTTP.URL, http.MethodPost, "/api/v1/spawn/repos/nwverse/verify/attest", rogueCOB, nil); code != http.StatusForbidden {
		t.Fatalf("expected rogue attester rejected 403, got %d", code)
	}

	// 2) Tampered signature on trusted key MUST be rejected with 403.
	tamperedCOB := federation.SignedCOB{Kind: federation.COBAttestation, Repo: "nwverse/verify", ID: "att-tampered", Seq: 1, Payload: attPayload}
	_ = federation.SignCOB(&tamperedCOB, trustedKP)
	tamperedCOB.Payload = []byte(`{"id":"att-tampered","check_id":"spawn-gate","verdict":"fail"}`)
	if code := postJSON(t, h.cpHTTP.URL, http.MethodPost, "/api/v1/spawn/repos/nwverse/verify/attest", tamperedCOB, nil); code != http.StatusForbidden {
		t.Fatalf("expected tampered COB rejected 403, got %d", code)
	}

	// 3) Wrong policy_hash signed even by trusted key MUST be rejected with 403.
	wrongPolicyPayload, _ := json.Marshal(model.Attestation{
		ID: "att-stale-policy", CheckID: "spawn-gate", BaseOID: baseOID, HeadOID: baseOID, PolicyHash: "deadbeef00000000", Verdict: model.VerdictPass,
	})
	wrongPolicyCOB := federation.SignedCOB{Kind: federation.COBAttestation, Repo: "nwverse/verify", ID: "att-stale-policy", Seq: 1, Payload: wrongPolicyPayload}
	_ = federation.SignCOB(&wrongPolicyCOB, trustedKP)
	if code := postJSON(t, h.cpHTTP.URL, http.MethodPost, "/api/v1/spawn/repos/nwverse/verify/attest", wrongPolicyCOB, nil); code != http.StatusForbidden {
		t.Fatalf("expected mismatched policy_hash rejected 403, got %d", code)
	}
}

func TestDecentralized_CrossOrgFederatedPRAndSpawnBundleIngest(t *testing.T) {
	orgA := newSplitHarness(t)
	orgB := newSplitHarness(t)

	kpGate := mustKeyPair(t)
	kpWorker := mustKeyPair(t)
	delegates := federation.DelegatesConfig{
		Version:         1,
		Quorum:          1,
		SequencerPubKey: kpGate.PubKeyHex(),
		Delegates: []federation.Delegate{
			{ID: "orb-gate", PubKey: kpGate.PubKeyHex(), Roles: []string{"delegate", "sequencer", "attester"}},
			{ID: "worker-n252", PubKey: kpWorker.PubKeyHex(), Roles: []string{"delegate"}},
		},
	}
	orgA.createRepo(model.RepoConfig{Owner: "nwverse", Name: "spawn-fed", Mode: model.ModePrimary})
	orgB.createRepo(model.RepoConfig{Owner: "nwverse", Name: "spawn-fed", Mode: model.ModePrimary})
	baseOID := seedRepoWithDelegates(t, orgA.gitRemote("nwverse", "spawn-fed"), delegates)
	mustGit(t, orgB.dp.GitDir("nwverse", "spawn-fed"), "fetch", orgA.gitRemote("nwverse", "spawn-fed"), "refs/heads/main:refs/heads/main")

	// Simulate a DB-blind spawn-node worker producing a real `AgentReturn` Git bundle (`base..head` + sha256 + FencingToken).
	workerClone := filepath.Join(t.TempDir(), "worker")
	mustGit(t, t.TempDir(), "clone", orgA.gitRemote("nwverse", "spawn-fed"), workerClone)
	mustGit(t, workerClone, "config", "user.name", "Spawn Worker")
	mustGit(t, workerClone, "config", "user.email", "worker@spawn.local")
	writeFile(t, workerClone, "feature/spawn_core.go", "package feature\n")
	mustGit(t, workerClone, "add", ".")
	mustGit(t, workerClone, "commit", "-m", "feat: spawn bundle delivery")
	headOID := strings.TrimSpace(mustGit(t, workerClone, "rev-parse", "HEAD"))

	bundlePath := filepath.Join(t.TempDir(), "return.bundle")
	mustGit(t, workerClone, "bundle", "create", bundlePath, baseOID+"..HEAD")
	bundleBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(bundleBytes)
	bundleHex := hex.EncodeToString(sum[:])

	chgPayload, _ := json.Marshal(model.Change{
		ChangeID: "spawn-task-42", Title: "Spawn Task 42", SourceRef: "refs/changes/spawn-task-42/head",
		TargetBranch: "main", BaseOID: baseOID, HeadOID: headOID, State: model.ChangeQueued,
	})
	signedChange := federation.SignedCOB{Kind: federation.COBChange, Repo: "nwverse/spawn-fed", ID: "spawn-task-42", Seq: 1, AuthorID: "worker-n252", Payload: chgPayload}
	_ = federation.SignCOB(&signedChange, kpWorker)

	// Ingest bundle into Org A via Spawn core component endpoint!
	var ingestResp wire.SpawnBundleIngestResponse
	code := postJSON(t, orgA.cpHTTP.URL, http.MethodPost, "/api/v1/spawn/repos/nwverse/spawn-fed/ingest-bundle", wire.SpawnBundleIngestRequest{
		TaskID:       "task-42",
		Title:        "Spawn Task 42",
		TargetBranch: "main",
		BaseOID:      baseOID,
		HeadOID:      headOID,
		BundleSHA256: bundleHex,
		BundleBase64: base64.StdEncoding.EncodeToString(bundleBytes),
		Authority:    federation.FencingToken{NodeID: "n252", BootID: "boot-1", LeaseEpoch: 3},
		SignedChange: &signedChange,
	}, &ingestResp)
	if code != http.StatusCreated {
		t.Fatalf("ingest-bundle HTTP %d", code)
	}
	if ingestResp.FencingVerdict.Kind != federation.FencingAccepted || ingestResp.Change.Mergeability.Kind != model.MergeClean {
		t.Fatalf("unexpected ingest response: %+v", ingestResp)
	}

	// Sign & attach an orb-gate Ed25519 Attestation on Org A.
	attPayload, _ := json.Marshal(model.Attestation{
		ID: "att-task-42", CheckID: "spawn-gate", BaseOID: baseOID, HeadOID: headOID, Verdict: model.VerdictPass,
	})
	attCOB := federation.SignedCOB{Kind: federation.COBAttestation, Repo: "nwverse/spawn-fed", ID: "att-task-42", Seq: 1, AuthorID: "orb-gate", Payload: attPayload}
	_ = federation.SignCOB(&attCOB, kpGate)
	if code := postJSON(t, orgA.cpHTTP.URL, http.MethodPost, "/api/v1/spawn/repos/nwverse/spawn-fed/attest", attCOB, nil); code != http.StatusCreated {
		t.Fatalf("spawn attest HTTP %d", code)
	}

	// Independent Org B node pulls standard Git + signed COBs from Org A, verifies offline, and lands atomically!
	var syncB wire.FederationSyncResponse
	if code := postJSON(t, orgB.cpHTTP.URL, http.MethodPost, "/api/v1/federation/repos/nwverse/spawn-fed/sync", map[string]string{
		"peer_git_url": orgA.dpHTTP.URL + "/all/nwverse/spawn-fed.git",
	}, &syncB); code != http.StatusOK {
		t.Fatalf("orgB sync HTTP %d", code)
	}
	if syncB.ValidCOBs != 2 || syncB.ProjectedChange != 1 || syncB.ProjectedAttest != 1 {
		t.Fatalf("orgB failed to project federated PR + attestation: %+v", syncB)
	}
	var landed model.Change
	if code := postJSON(t, orgB.cpHTTP.URL, http.MethodPost, "/api/v1/repos/nwverse/spawn-fed/pulls/1/land", nil, &landed); code != http.StatusOK {
		t.Fatalf("orgB land federated change HTTP %d", code)
	}
	if landed.State != model.ChangeMerged || landed.MergedCommitOID == "" {
		t.Fatalf("expected merged federated change on orgB, got %+v", landed)
	}
}
