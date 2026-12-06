package webhttp

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestInlineScriptSHA256SourcesAndCSP(t *testing.T) {
	html := []byte(`<html><body><script>console.log("hi");</script></body></html>`)
	raw := []byte(`function main() {}`)
	hashes := InlineScriptSHA256Sources([][]byte{html}, raw)
	if len(hashes) != 2 {
		t.Fatalf("expected 2 script hashes, got %d (%v)", len(hashes), hashes)
	}
	csp := BuildStrictDashboardCSP(hashes)
	if strings.Contains(csp, "'unsafe-inline'") && strings.Index(csp, "script-src") < strings.Index(csp, "'unsafe-inline'") && strings.Index(csp, "'unsafe-inline'") < strings.Index(csp, "style-src") {
		t.Fatalf("script-src must not contain unsafe-inline: %s", csp)
	}
	if !strings.Contains(csp, hashes[0]) || !strings.Contains(csp, hashes[1]) {
		t.Fatalf("CSP missing computed hashes: %s", csp)
	}
}

func TestEmbeddedStaticHandlerETagAndGzip(t *testing.T) {
	memFS := fstest.MapFS{
		"app.js": &fstest.MapFile{
			Data: []byte(strings.Repeat("console.log('kubebee-sre');\n", 32)),
		},
		"bundle.zip": &fstest.MapFile{
			Data: []byte("PK\x03\x04binary"),
		},
	}

	h := GzipMiddleware(SecurityHeadersMiddleware(
		BuildStrictDashboardCSP(nil),
		NewEmbeddedStaticHandler(memFS, "private, no-cache", "Authorization"),
	))

	req := httptest.NewRequest(http.MethodGet, "/app.js", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /app.js status = %d, want 200", rr.Code)
	}
	if rr.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", rr.Header().Get("Content-Encoding"))
	}
	if rr.Header().Get("ETag") == "" {
		t.Fatal("missing ETag header")
	}
	if rr.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", rr.Header().Get("X-Content-Type-Options"))
	}
	gr, err := gzip.NewReader(rr.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader error: %v", err)
	}
	plain, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil || !strings.Contains(string(plain), "kubebee-sre") {
		t.Fatalf("unexpected decoded body: %q (err=%v)", string(plain), err)
	}

	condReq := httptest.NewRequest(http.MethodGet, "/app.js", nil)
	condReq.Header.Set("If-None-Match", rr.Header().Get("ETag"))
	condReq.Header.Set("Accept-Encoding", "gzip")
	condRR := httptest.NewRecorder()
	h.ServeHTTP(condRR, condReq)
	if condRR.Code != http.StatusNotModified {
		t.Fatalf("conditional GET /app.js status = %d, want 304", condRR.Code)
	}
	if condRR.Body.Len() != 0 {
		t.Fatalf("304 body len = %d, want 0", condRR.Body.Len())
	}

	zipReq := httptest.NewRequest(http.MethodGet, "/bundle.zip", nil)
	zipReq.Header.Set("Accept-Encoding", "gzip")
	zipRR := httptest.NewRecorder()
	h.ServeHTTP(zipRR, zipReq)
	if zipRR.Header().Get("Content-Encoding") != "" {
		t.Fatalf("binary zip should not be gzipped, got %q", zipRR.Header().Get("Content-Encoding"))
	}
}
