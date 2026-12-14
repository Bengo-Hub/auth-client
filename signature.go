package authclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"golang.org/x/sync/singleflight"
)

// Saved user signatures (2026-12-14). auth-api owns one signature per user in private object
// storage; a service prints it on approvals and documents by calling SignatureClient.UserSignature,
// which asks auth-api's S2S endpoint for the version and a short signed link, downloads the PNG and
// keeps it in memory keyed by user and version. Nothing is written to the service's database or
// disk. Wire the auth.user.signature_updated event to InvalidateUserSignature so a replaced or
// deleted signature is dropped at once on every pod:
//
//	sub.On(authclient.EventUserSignatureUpdated, func(e events.Event) {
//		authclient.InvalidateUserSignature(e.Data["user_id"].(string))
//	})
//
// A missing signature is never an error: UserSignature answers (nil, "", nil) and the document
// prints a blank signature line.

// EventUserSignatureUpdated is published by auth-api when a user saves, replaces or deletes their
// signature; data carries user_id, tenant_id and version ("" after a delete).
const EventUserSignatureUpdated = "auth.user.signature_updated"

const (
	signatureMetaTTL       = 5 * time.Minute
	signatureMetaCacheSize = 2000
	signatureImageEntries  = 256
	signatureMaxBytes      = 2 << 20
	signatureMaxAttempts   = 3
	signatureBaseBackoff   = 200 * time.Millisecond
	signatureMaxBackoff    = 2 * time.Second
	signatureLoadTimeout   = 30 * time.Second
)

// signatureMeta is auth-api's answer for one user (S2S /users/{id}/signature).
type signatureMeta struct {
	Exists  bool   `json:"exists"`
	Version string `json:"version"`
	URL     string `json:"url"`
}

type signatureImage struct {
	version string
	data    []byte
}

// SignatureClient fetches users' saved signatures from auth-api. Safe for concurrent use; build one
// per service and share it.
type SignatureClient struct {
	authURL string
	apiKey  string
	http    *http.Client

	meta   *expirable.LRU[string, signatureMeta]
	images *lru.Cache[string, signatureImage]
	flight singleflight.Group

	// maxAttempts and backoff are fields so tests can shorten the waits.
	maxAttempts int
	backoff     func(attempt int) time.Duration
}

// NewSignatureClient builds a client for auth-api at authURL, authenticating with the internal
// service key (X-API-Key). httpClient may be nil.
func NewSignatureClient(authURL, apiKey string, httpClient *http.Client) *SignatureClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	images, _ := lru.New[string, signatureImage](signatureImageEntries)
	c := &SignatureClient{
		authURL:     strings.TrimRight(strings.TrimSpace(authURL), "/"),
		apiKey:      strings.TrimSpace(apiKey),
		http:        httpClient,
		meta:        expirable.NewLRU[string, signatureMeta](signatureMetaCacheSize, nil, signatureMetaTTL),
		images:      images,
		maxAttempts: signatureMaxAttempts,
		backoff:     jitteredBackoff,
	}
	signatureClientsMu.Lock()
	signatureClients = append(signatureClients, c)
	signatureClientsMu.Unlock()
	return c
}

var (
	signatureClientsMu sync.Mutex
	signatureClients   []*SignatureClient
)

// InvalidateUserSignature drops a user's cached signature from every SignatureClient in this
// process. Call it when auth.user.signature_updated arrives.
func InvalidateUserSignature(userID string) {
	signatureClientsMu.Lock()
	cs := append([]*SignatureClient(nil), signatureClients...)
	signatureClientsMu.Unlock()
	for _, c := range cs {
		c.Invalidate(userID)
	}
}

// Invalidate drops one user's cached metadata from this client. The image stays: it is only
// served when its version matches fresh metadata, so an unchanged signature is not downloaded again.
func (c *SignatureClient) Invalidate(userID string) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return
	}
	for _, k := range c.meta.Keys() {
		if strings.HasSuffix(k, "|"+userID) {
			c.meta.Remove(k)
		}
	}
}

// UserSignature returns the user's saved signature PNG and its version, or (nil, "", nil) when the
// user has none (or is unknown to auth-api). The bytes are a copy the caller may keep.
func (c *SignatureClient) UserSignature(ctx context.Context, userID string) ([]byte, string, error) {
	return c.UserSignatureInTenant(ctx, "", userID)
}

// UserSignatureInTenant is UserSignature limited to members of tenantID: a user outside that tenant
// answers (nil, "", nil). An empty tenantID means no limit.
func (c *SignatureClient) UserSignatureInTenant(ctx context.Context, tenantID, userID string) ([]byte, string, error) {
	tenantID, userID = strings.TrimSpace(tenantID), strings.TrimSpace(userID)
	if userID == "" {
		return nil, "", nil
	}
	if c.authURL == "" || c.apiKey == "" {
		return nil, "", errors.New("signature: auth-api URL and service key are required")
	}
	key := tenantID + "|" + userID
	out, err, _ := c.flight.Do(key, func() (any, error) {
		// Shared by every caller waiting on this user, so one caller's cancel does not fail the
		// others; still bounded in time.
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), signatureLoadTimeout)
		defer cancel()
		return c.load(lctx, key, tenantID, userID)
	})
	if err != nil {
		return nil, "", err
	}
	img := out.(signatureImage)
	if img.data == nil {
		return nil, "", nil
	}
	return append([]byte(nil), img.data...), img.version, nil
}

// load answers the image for one user. A download refused with 403 or 404 (the link expired, or
// the signature was replaced meanwhile) drops the metadata and asks auth-api again, within the same
// bounded number of attempts.
func (c *SignatureClient) load(ctx context.Context, key, tenantID, userID string) (signatureImage, error) {
	var lastErr error
	for attempt := 0; attempt < c.maxAttempts; attempt++ {
		if attempt > 0 {
			if err := sleepCtx(ctx, c.backoff(attempt)); err != nil {
				return signatureImage{}, err
			}
		}
		meta, ok := c.meta.Get(key)
		if !ok {
			m, retry, err := c.fetchMeta(ctx, tenantID, userID)
			if err != nil {
				lastErr = err
				if !retry {
					return signatureImage{}, err
				}
				continue
			}
			meta = m
			c.meta.Add(key, meta)
		}
		if !meta.Exists || meta.Version == "" {
			return signatureImage{}, nil
		}
		if img, ok := c.images.Get(userID); ok && img.version == meta.Version {
			return img, nil
		}
		data, stale, retry, err := c.download(ctx, meta.URL)
		if err != nil {
			lastErr = err
			if stale {
				c.meta.Remove(key)
			}
			if !retry && !stale {
				return signatureImage{}, err
			}
			continue
		}
		img := signatureImage{version: meta.Version, data: data}
		c.images.Add(userID, img)
		return img, nil
	}
	return signatureImage{}, fmt.Errorf("signature: gave up after %d attempts: %w", c.maxAttempts, lastErr)
}

// fetchMeta asks auth-api for the user's signature metadata. retry reports whether the failure is
// worth another attempt (network error, 429, 5xx).
func (c *SignatureClient) fetchMeta(ctx context.Context, tenantID, userID string) (signatureMeta, bool, error) {
	endpoint := c.authURL + "/api/v1/s2s/users/" + url.PathEscape(userID) + "/signature"
	if tenantID != "" {
		endpoint += "?tenant_id=" + url.QueryEscape(tenantID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return signatureMeta{}, false, err
	}
	req.Header.Set("X-API-Key", c.apiKey)
	resp, err := c.http.Do(req)
	if err != nil {
		return signatureMeta{}, true, fmt.Errorf("signature meta: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		// Unknown user, or not a member of the tenant: no signature to print.
		return signatureMeta{}, false, nil
	case resp.StatusCode == http.StatusOK:
	default:
		return signatureMeta{}, retryableStatus(resp.StatusCode), fmt.Errorf("signature meta: HTTP %d", resp.StatusCode)
	}
	var m signatureMeta
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&m); err != nil {
		return signatureMeta{}, true, fmt.Errorf("signature meta: decode: %w", err)
	}
	if m.Exists && m.URL == "" {
		return signatureMeta{}, true, errors.New("signature meta: no download link")
	}
	return m, false, nil
}

// download reads the signed link. The link carries its own signature, so no service key is sent
// (it may point at the object store, outside our services). stale reports a 403 or 404, meaning the
// link expired or the object was replaced.
func (c *SignatureClient) download(ctx context.Context, link string) (data []byte, stale, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return nil, false, false, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, false, true, fmt.Errorf("signature download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
		return nil, true, false, fmt.Errorf("signature download: HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, retryableStatus(resp.StatusCode), fmt.Errorf("signature download: HTTP %d", resp.StatusCode)
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, signatureMaxBytes+1))
	if err != nil {
		return nil, false, true, fmt.Errorf("signature download: %w", err)
	}
	if len(data) > signatureMaxBytes {
		return nil, false, false, errors.New("signature download: image too large")
	}
	if http.DetectContentType(data) != "image/png" {
		return nil, false, false, errors.New("signature download: not a PNG")
	}
	return data, false, false, nil
}

func retryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code >= 500
}

// jitteredBackoff is exponential backoff with full jitter: a random wait up to
// base * 2^(attempt-1), capped.
func jitteredBackoff(attempt int) time.Duration {
	ceiling := signatureBaseBackoff << (attempt - 1)
	if ceiling > signatureMaxBackoff || ceiling <= 0 {
		ceiling = signatureMaxBackoff
	}
	return time.Duration(rand.Int64N(int64(ceiling)) + 1)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
