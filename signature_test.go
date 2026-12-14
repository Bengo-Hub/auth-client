package authclient

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testSignaturePNG(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewNRGBA(image.Rect(0, 0, 4, 2))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// fakeSignatureAuth serves the S2S signature endpoint and the signed image link.
type fakeSignatureAuth struct {
	mu          sync.Mutex
	exists      bool
	version     string
	image       []byte
	metaStatus  []int // answered in order before a 200; empty means 200
	imageStatus []int
	metaCalls   atomic.Int32
	imageCalls  atomic.Int32
	lastTenant  string
	keyOnImage  bool
	srv         *httptest.Server
}

func newFakeSignatureAuth(t *testing.T) *fakeSignatureAuth {
	f := &fakeSignatureAuth{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/s2s/users/{id}/signature", func(w http.ResponseWriter, r *http.Request) {
		f.metaCalls.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("X-API-Key") != "svc-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.lastTenant = r.URL.Query().Get("tenant_id")
		if len(f.metaStatus) > 0 {
			code := f.metaStatus[0]
			f.metaStatus = f.metaStatus[1:]
			w.WriteHeader(code)
			return
		}
		link := ""
		if f.exists {
			link = f.srv.URL + "/signed/" + f.version + ".png"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"exists": f.exists, "version": f.version, "url": link})
	})
	mux.HandleFunc("/signed/", func(w http.ResponseWriter, r *http.Request) {
		f.imageCalls.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("X-API-Key") != "" {
			f.keyOnImage = true
		}
		if len(f.imageStatus) > 0 {
			code := f.imageStatus[0]
			f.imageStatus = f.imageStatus[1:]
			w.WriteHeader(code)
			return
		}
		_, _ = w.Write(f.image)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSignatureAuth) set(exists bool, version string, img []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exists, f.version, f.image = exists, version, img
}

func newTestSignatureClient(f *fakeSignatureAuth) *SignatureClient {
	c := NewSignatureClient(f.srv.URL+"/", "svc-key", nil)
	c.backoff = func(int) time.Duration { return time.Millisecond }
	return c
}

func TestUserSignatureNone(t *testing.T) {
	f := newFakeSignatureAuth(t)
	c := newTestSignatureClient(f)
	for i := 0; i < 2; i++ {
		data, version, err := c.UserSignature(context.Background(), "u1")
		if data != nil || version != "" || err != nil {
			t.Fatalf("no signature: %v %q %v", data, version, err)
		}
	}
	if n := f.metaCalls.Load(); n != 1 {
		t.Errorf("the empty answer is cached: %d meta calls", n)
	}
}

func TestUserSignatureCachedByVersion(t *testing.T) {
	f := newFakeSignatureAuth(t)
	img := testSignaturePNG(t)
	f.set(true, "v1", img)
	c := newTestSignatureClient(f)

	data, version, err := c.UserSignature(context.Background(), "u1")
	if err != nil || version != "v1" || !bytes.Equal(data, img) {
		t.Fatalf("first: %q %v", version, err)
	}
	data[0] = 0 // the caller's copy must not reach the cache
	if data, _, _ = c.UserSignature(context.Background(), "u1"); !bytes.Equal(data, img) {
		t.Fatal("cache was changed through a returned slice")
	}
	if f.metaCalls.Load() != 1 || f.imageCalls.Load() != 1 {
		t.Fatalf("second call must be served from memory: %d meta, %d image", f.metaCalls.Load(), f.imageCalls.Load())
	}
	if f.keyOnImage {
		t.Error("the service key must not be sent to the signed link")
	}

	// Invalidate with the same version: metadata again, image still from memory.
	c.Invalidate("u1")
	if _, v, _ := c.UserSignature(context.Background(), "u1"); v != "v1" || f.metaCalls.Load() != 2 || f.imageCalls.Load() != 1 {
		t.Fatalf("same version after invalidate: %q, %d meta, %d image", v, f.metaCalls.Load(), f.imageCalls.Load())
	}

	// A new version arrives through the event: the package-level invalidation reaches this client.
	f.set(true, "v2", img)
	InvalidateUserSignature("u1")
	if _, v, _ := c.UserSignature(context.Background(), "u1"); v != "v2" || f.imageCalls.Load() != 2 {
		t.Fatalf("new version: %q, %d image calls", v, f.imageCalls.Load())
	}

	// Deleted: nothing to print.
	f.set(false, "", nil)
	c.Invalidate("u1")
	if data, v, err := c.UserSignature(context.Background(), "u1"); data != nil || v != "" || err != nil {
		t.Fatalf("after delete: %v %q %v", data, v, err)
	}
}

func TestUserSignatureRetriesBounded(t *testing.T) {
	f := newFakeSignatureAuth(t)
	f.set(true, "v1", testSignaturePNG(t))
	f.metaStatus = []int{http.StatusServiceUnavailable, http.StatusBadGateway}
	c := newTestSignatureClient(f)
	if _, v, err := c.UserSignature(context.Background(), "u1"); err != nil || v != "v1" {
		t.Fatalf("third attempt should succeed: %q %v", v, err)
	}
	if n := f.metaCalls.Load(); n != 3 {
		t.Errorf("want 3 meta calls, got %d", n)
	}

	f2 := newFakeSignatureAuth(t)
	f2.metaStatus = []int{500, 500, 500, 500, 500}
	c2 := newTestSignatureClient(f2)
	if _, _, err := c2.UserSignature(context.Background(), "u1"); err == nil {
		t.Fatal("a failing auth-api must give an error")
	}
	if n := f2.metaCalls.Load(); n != 3 {
		t.Errorf("at most 3 attempts, got %d", n)
	}

	// A client error is not retried.
	f3 := newFakeSignatureAuth(t)
	f3.metaStatus = []int{http.StatusBadRequest}
	c3 := newTestSignatureClient(f3)
	if _, _, err := c3.UserSignature(context.Background(), "u1"); err == nil || f3.metaCalls.Load() != 1 {
		t.Errorf("400 must fail at once: %v, %d calls", err, f3.metaCalls.Load())
	}
}

func TestUserSignatureStaleLinkRefetches(t *testing.T) {
	f := newFakeSignatureAuth(t)
	f.set(true, "v1", testSignaturePNG(t))
	f.imageStatus = []int{http.StatusForbidden}
	c := newTestSignatureClient(f)
	if _, v, err := c.UserSignature(context.Background(), "u1"); err != nil || v != "v1" {
		t.Fatalf("expired link must be renewed: %q %v", v, err)
	}
	if f.metaCalls.Load() != 2 || f.imageCalls.Load() != 2 {
		t.Errorf("want 2 meta and 2 image calls, got %d and %d", f.metaCalls.Load(), f.imageCalls.Load())
	}
}

func TestUserSignatureInTenant(t *testing.T) {
	f := newFakeSignatureAuth(t)
	f.metaStatus = []int{http.StatusNotFound}
	c := newTestSignatureClient(f)
	data, v, err := c.UserSignatureInTenant(context.Background(), "t1", "u1")
	if data != nil || v != "" || err != nil {
		t.Fatalf("not a member: %v %q %v", data, v, err)
	}
	if f.lastTenant != "t1" {
		t.Errorf("tenant_id not sent: %q", f.lastTenant)
	}
}

func TestUserSignatureNotPNG(t *testing.T) {
	f := newFakeSignatureAuth(t)
	f.set(true, "v1", []byte("<html>not an image</html>"))
	c := newTestSignatureClient(f)
	if _, _, err := c.UserSignature(context.Background(), "u1"); err == nil {
		t.Fatal("a non-PNG download must be refused")
	}
}

func TestJitteredBackoffBounds(t *testing.T) {
	for attempt := 1; attempt < 40; attempt++ {
		d := jitteredBackoff(attempt)
		if d <= 0 || d > signatureMaxBackoff {
			t.Fatalf("attempt %d: %v out of bounds", attempt, d)
		}
	}
}
