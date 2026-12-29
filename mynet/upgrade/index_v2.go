package upgrade

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// IndexScopeV2 identifies a PU07 product or a PU08 edition and its exact target.
type IndexScopeV2 struct {
	Product, Channel string
	Target           PackageTargetV2 // empty for product indexes
}

func (s IndexScopeV2) endpoint() (path, query, domain string, err error) {
	q := url.Values{"channel": {s.Channel}}
	switch s.Channel {
	case "stable", "beta", "dev":
	default:
		return "", "", "", errors.New("invalid index channel")
	}
	if LogicalPackagesV2[s.Product] && s.Target == (PackageTargetV2{}) {
		return "/d/v2/" + s.Product + "/manifest.json", "?" + q.Encode(), DomainPackageIndexV2, nil
	}
	t := s.Target
	if (s.Product != "mynet" && s.Product != "mynet-lite" && s.Product != "mynet-cli") || t.OS == "" || t.Arch == "" {
		return "", "", "", errors.New("invalid bundle scope")
	}
	for k, v := range map[string]string{"os": t.OS, "arch": t.Arch, "libc": t.Libc, "sdk_series": t.SDKSeries, "abi": t.ABI} {
		if v != "" {
			q.Set(k, v)
		}
	}
	return "/d/v2/" + s.Product + "/bundle-manifest.json", "?" + q.Encode(), DomainBundleManifestV2, nil
}

type indexArtifact struct {
	Channel, Version string
	SHA256           string `json:"sha256"`
	Paused           bool   `json:"paused"`
	Revoked          bool   `json:"revoked"`
}

type indexDocument struct {
	Schema                    int
	Package, Edition, Channel string
	Sequence                  uint64
	KeyID                     string    `json:"key_id"`
	Issued                    time.Time `json:"issued_at"`
	Expires                   time.Time `json:"expires_at"`
	Target                    PackageTargetV2
	Candidates                []indexArtifact
	Installers                []indexArtifact
	Recommended               map[string]indexArtifact

	Revocations struct{ Keys, Artifacts []string }
}

// IndexTrustV2 persists only anti-rollback and revocation data. Offline reads
// never produce a new plan. Key rotation uses the overlap of built-in keys.
type IndexTrustV2 struct {
	Highest         map[string]IndexPinV2
	Keys, Artifacts map[string]bool
	CheckedAt       time.Time
}
type IndexPinV2 struct {
	Sequence      uint64
	SHA256, KeyID string
	Expires       time.Time
}
type IndexSnapshotV2 struct {
	pins     map[string]IndexPinV2
	raw      map[IndexScopeV2]string
	allowed  map[IndexScopeV2]map[string]bool
	signers  map[string]bool
	required []string
}

// Document returns a copy of the exact signed bytes and the plan digest.
func (s IndexSnapshotV2) Document(scope IndexScopeV2) ([]byte, string) {
	path, q, _, _ := scope.endpoint()
	return []byte(s.raw[scope]), s.pins[path+q].SHA256
}

func LoadIndexTrustV2(state string) (IndexTrustV2, error) {
	var t IndexTrustV2
	b, err := os.ReadFile(filepath.Join(state, "index-trust-v2.json"))
	if errors.Is(err, os.ErrNotExist) {
		return IndexTrustV2{Highest: map[string]IndexPinV2{}, Keys: map[string]bool{}, Artifacts: map[string]bool{}}, nil
	}
	if err != nil {
		return t, err
	}
	if json.Unmarshal(b, &t) != nil || t.Highest == nil || t.Keys == nil || t.Artifacts == nil {
		return t, errors.New("invalid index trust state")
	}
	return t, nil
}

// A stalled connection can consume the entire LuCI check budget. Retry
// only transport failures, never HTTP status, signature or policy errors.
func (c *indexClient) indexBytes(path string) ([]byte, error) {
	raw, err := c.getBytes(path)
	if err == nil || !IsOpenWrtV2() {
		return raw, err
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() || errors.Is(err, io.ErrUnexpectedEOF) {
		return c.getBytes(path)
	}
	return raw, err
}

var errIndexNotPublished = errors.New("product index not published")

func indexMissing(err error) bool {
	var status *indexHTTPError
	return errors.As(err, &status) && status.status == http.StatusNotFound
}

func (c *indexClient) signedIndex(scope IndexScopeV2, keys []string) (indexDocument, []byte, error) {
	path, q, domain, err := scope.endpoint()
	if err != nil {
		return indexDocument{}, nil, err
	}
	// The latest pointer may move between the two HTTP requests; fetch both concurrently
	// to cut per-scope latency in half while keeping the retry on transient mismatch.
	for attempt := 0; attempt < 2; attempt++ {
		var raw, sig []byte
		var rawErr, sigErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			raw, rawErr = c.indexBytes(path + q)
		}()
		go func() {
			defer wg.Done()
			sig, sigErr = c.indexBytes(path + ".sig" + q)
		}()
		wg.Wait()
		if indexMissing(rawErr) && indexMissing(sigErr) {
			return indexDocument{}, nil, fmt.Errorf("%w: %w", errIndexNotPublished, rawErr)
		}
		if rawErr != nil {
			return indexDocument{}, nil, rawErr
		}
		if sigErr != nil {
			return indexDocument{}, nil, sigErr
		}
		err = VerifyRawSignatureV2(domain, raw, string(sig), keys)
		if err != nil {
			continue
		}
		var doc indexDocument
		if CheckNoDuplicateJSONKeys(raw) != nil || json.Unmarshal(raw, &doc) != nil || doc.Schema != ContractV2Schema || doc.Sequence == 0 ||
			doc.Channel != scope.Channel || doc.KeyID != strings.Split(strings.TrimSpace(string(sig)), ":")[1] ||
			doc.Revocations.Keys == nil || doc.Revocations.Artifacts == nil || doc.Issued.IsZero() {
			return doc, nil, errors.New("invalid signed index header")
		}
		if domain == DomainPackageIndexV2 {
			for _, a := range doc.Candidates {
				if a.Channel == "" || !ChannelAllows(scope.Channel, a.Channel) || (a.Channel == "stable" && strings.Contains(strings.SplitN(a.Version, "+", 2)[0], "-")) {
					return doc, nil, errors.New("candidate channel mismatch")
				}
			}
			if doc.Package != scope.Product || doc.Edition != "" || doc.Candidates == nil {
				return doc, nil, errors.New("package index mismatch")
			}
		} else if doc.Edition != scope.Product || doc.Package != "" || doc.Target != scope.Target || len(doc.Recommended) == 0 || len(doc.Installers) == 0 {
			return doc, nil, errors.New("bundle index mismatch")
		}
		return doc, raw, nil
	}
	return indexDocument{}, nil, err
}

// FetchIndexSnapshotV2 pins all requested indexes or returns no usable snapshot.
// A verified revocation survives a later failure fetching another product.
func FetchIndexSnapshotV2(base, state string, scopes []IndexScopeV2) (IndexSnapshotV2, error) {
	return fetchSnapshot(base, state, scopes, TrustedReleasePublicKeys, time.Now)
}

// FetchPlanIndexesV2 probes optional additions alongside the installed set.
// Only an unpublished manifest/signature pair can be absent. Signature,
// sequence, revocation and trust errors remain fatal.
func FetchPlanIndexesV2(base, state string, required, optional []IndexScopeV2) (IndexSnapshotV2, []IndexScopeV2, error) {
	snap, err := fetchSnapshot(base, state, required, TrustedReleasePublicKeys, time.Now, optional...)
	included := slices.Clone(required)
	for _, scope := range optional {
		if _, ok := snap.raw[scope]; ok {
			included = append(included, scope)
		}
	}
	return snap, included, err
}

func fetchSnapshot(base, state string, scopes []IndexScopeV2, keys []string, clock func() time.Time, optional ...IndexScopeV2) (IndexSnapshotV2, error) {
	var empty IndexSnapshotV2
	if state == "" || len(scopes) == 0 {
		return empty, errors.New("missing index scopes or state directory")
	}
	c, err := newIndexClient(base, nil)
	if err != nil {
		return empty, err
	}
	if IsOpenWrtV2() {
		c.hc = &http.Client{Timeout: 6 * time.Second}
	}
	if err = os.MkdirAll(state, 0700); err != nil {
		return empty, err
	}
	snap := IndexSnapshotV2{pins: map[string]IndexPinV2{}, raw: map[IndexScopeV2]string{}, allowed: map[IndexScopeV2]map[string]bool{}, signers: map[string]bool{}}
	for _, encoded := range keys {
		if pub, e := ParsePublicKey(encoded); e == nil {
			snap.signers[KeyID(pub)] = true
		}
	}
	uniqueScopes := make([]IndexScopeV2, 0, len(scopes))
	seenScopes := make(map[IndexScopeV2]bool, len(scopes))
	for _, scope := range slices.Concat(scopes, optional) {
		if !seenScopes[scope] {
			seenScopes[scope] = true
			uniqueScopes = append(uniqueScopes, scope)
		}
	}
	type fetchResult struct {
		doc indexDocument
		raw []byte
		err error
	}
	results := make([]fetchResult, len(uniqueScopes))
	const maxFetchConcurrency = 6
	sem := make(chan struct{}, maxFetchConcurrency)
	var wg sync.WaitGroup
	for i, scope := range uniqueScopes {
		wg.Add(1)
		go func(idx int, sc IndexScopeV2) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			doc, raw, fetchErr := c.signedIndex(sc, keys)
			results[idx] = fetchResult{doc: doc, raw: raw, err: fetchErr}
		}(i, scope)
	}
	wg.Wait()
	for i, scope := range uniqueScopes {
		res := results[i]
		if res.err != nil {
			if errors.Is(res.err, errIndexNotPublished) && !slices.Contains(scopes, scope) {
				continue
			}
			return empty, res.err
		}
		path, q, _, _ := scope.endpoint()
		digest := sha256.Sum256(res.raw)
		pin := IndexPinV2{res.doc.Sequence, hex.EncodeToString(digest[:]), res.doc.KeyID, res.doc.Expires.UTC()}
		if err = recordIndex(state, path+q, pin, res.doc, clock().UTC()); err != nil {
			return empty, err
		}
		for _, a := range res.doc.Recommended {
			snap.required = append(snap.required, a.SHA256)
		}
		snap.pins[path+q] = pin
		snap.raw[scope] = string(res.raw)
		snap.allowed[scope] = map[string]bool{}
		entries := res.doc.Candidates
		if res.doc.Edition != "" {
			entries = res.doc.Installers
		}
		for _, a := range entries {
			if !a.Paused && !a.Revoked {
				snap.allowed[scope][a.SHA256] = true
			}
		}
	}
	trust, err := LoadIndexTrustV2(state)
	if err != nil {
		return empty, err
	}
	if err = trust.checkPins(snap, clock()); err != nil {
		return empty, err
	}
	return snap, nil
}

func recordIndex(state, scope string, pin IndexPinV2, doc indexDocument, now time.Time) error {
	unlock, err := LockUpdates(state)
	if err != nil {
		return err
	}
	defer unlock()
	t, err := LoadIndexTrustV2(state)
	if err != nil {
		return err
	}
	if now.Before(t.CheckedAt) || now.Before(doc.Issued) || !now.Before(doc.Expires) {
		return errors.New("index outside trust window")
	}
	prev := t.Highest[scope]
	if pin.Sequence < prev.Sequence || pin.Sequence == prev.Sequence && pin.SHA256 != prev.SHA256 {
		return errors.New("index rollback or conflicting sequence")
	}
	for _, k := range doc.Revocations.Keys {
		t.Keys[k] = true
	}
	if t.Keys[pin.KeyID] {
		return errors.New("revoked index signer")
	}
	for _, a := range doc.Revocations.Artifacts {
		t.Artifacts[strings.ToLower(a)] = true
	}
	for _, a := range doc.Candidates {
		if a.Revoked {
			t.Artifacts[a.SHA256] = true
		}
	}
	t.Highest[scope] = pin
	t.CheckedAt = now
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	path := filepath.Join(state, "index-trust-v2.json")
	if err = os.WriteFile(path+".tmp", b, 0600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func (t IndexTrustV2) checkPins(s IndexSnapshotV2, now time.Time) error {
	if len(s.pins) == 0 || now.Before(t.CheckedAt) {
		return errors.New("no trusted snapshot or clock rollback")
	}
	for _, a := range s.required {
		if t.Artifacts[a] {
			return errors.New("revoked bundle component")
		}
	}
	for scope, p := range s.pins {
		if t.Highest[scope] != p || t.Keys[p.KeyID] || !now.Before(p.Expires) {
			return fmt.Errorf("stale or revoked index %s", scope)
		}
	}
	return nil
}

// CheckActivation reloads known revocations before using an already verified package.
func (s IndexSnapshotV2) CheckActivation(state string, scope IndexScopeV2, artifact, keyID string) error {
	t, err := LoadIndexTrustV2(state)
	if err != nil {
		return err
	}
	if err = t.checkPins(s, time.Now()); err != nil {
		return err
	}
	if !s.allowed[scope][artifact] || len(artifact) != 64 || t.Artifacts[artifact] || !s.signers[keyID] || t.Keys[keyID] {
		return errors.New("artifact absent, paused or revoked")
	}
	return nil
}
