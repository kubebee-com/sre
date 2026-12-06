package webhttp

import (
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

var inlineScriptPattern = regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script>`)

var gzipWriterPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.DefaultCompression)
		return w
	},
}

// InlineScriptSHA256Sources returns CSP `'sha256-...'` hash tokens for all
// non-empty inline `<script>` elements inside the supplied HTML documents and
// any raw external script bodies injected dynamically via `textContent`.
func InlineScriptSHA256Sources(htmlDocs [][]byte, rawScripts ...[]byte) []string {
	seen := make(map[string]struct{})
	var tokens []string
	add := func(src []byte) {
		sum := sha256.Sum256(src)
		token := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		if _, exists := seen[token]; !exists {
			seen[token] = struct{}{}
			tokens = append(tokens, token)
		}
	}
	for _, doc := range htmlDocs {
		for _, match := range inlineScriptPattern.FindAllSubmatch(doc, -1) {
			if len(match) >= 2 && len(match[1]) > 0 {
				add(match[1])
			}
		}
	}
	for _, raw := range rawScripts {
		if len(raw) > 0 {
			add(raw)
		}
	}
	return tokens
}

// ContentETag returns a strong quoted HTTP ETag derived from SHA-256 of data.
func ContentETag(data []byte) string {
	sum := sha256.Sum256(data)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

// SetSecurityHeaders writes baseline Google modern web security headers if not
// already populated by a downstream handler.
func SetSecurityHeaders(h http.Header, csp string) {
	if csp != "" && h.Get("Content-Security-Policy") == "" {
		h.Set("Content-Security-Policy", csp)
	}
	if h.Get("X-Content-Type-Options") == "" {
		h.Set("X-Content-Type-Options", "nosniff")
	}
	if h.Get("X-Frame-Options") == "" {
		h.Set("X-Frame-Options", "DENY")
	}
	if h.Get("Referrer-Policy") == "" {
		h.Set("Referrer-Policy", "no-referrer")
	}
	if h.Get("Permissions-Policy") == "" {
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	}
	if h.Get("Cross-Origin-Opener-Policy") == "" {
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
	}
}

// AddVaryToken appends a Vary header token case-insensitively without duplicates.
func AddVaryToken(h http.Header, token string) {
	for _, existing := range h.Values("Vary") {
		for _, part := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return
			}
		}
	}
	h.Add("Vary", token)
}

// ETagMatches reports whether an If-None-Match header matches targetETag.
func ETagMatches(ifNoneMatch, targetETag string) bool {
	if ifNoneMatch == "" || targetETag == "" {
		return false
	}
	trimmedTarget := strings.TrimPrefix(strings.TrimSpace(targetETag), "W/")
	for _, candidate := range strings.Split(ifNoneMatch, ",") {
		c := strings.TrimSpace(candidate)
		if c == "*" {
			return true
		}
		c = strings.TrimPrefix(c, "W/")
		if c == trimmedTarget {
			return true
		}
	}
	return false
}

// ServeBytes serves an embedded asset with Content-Type, ETag/304 support,
// Cache-Control, Vary, and Content-Length.
func ServeBytes(w http.ResponseWriter, r *http.Request, contentType, cacheControl string, vary []string, body []byte) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	if cacheControl != "" {
		w.Header().Set("Cache-Control", cacheControl)
	}
	for _, v := range vary {
		AddVaryToken(w.Header(), v)
	}
	if cacheControl != "no-store" {
		etag := ContentETag(body)
		w.Header().Set("ETag", etag)
		if ETagMatches(r.Header.Get("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

// NewEmbeddedStaticHandler serves files from staticFS with strong ETags,
// 304 conditional validation, and explicit Cache-Control headers.
func NewEmbeddedStaticHandler(staticFS fs.FS, cacheControl string, vary ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		clean := strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(r.URL.Path, "/")), "/")
		if clean == "" || clean == "." {
			clean = "index.html"
		}
		data, err := fs.ReadFile(staticFS, clean)
		if err != nil {
			if clean != "index.html" {
				if sub, subErr := fs.ReadFile(staticFS, path.Join(clean, "index.html")); subErr == nil {
					clean = path.Join(clean, "index.html")
					data = sub
					err = nil
				}
			}
		}
		if err != nil {
			http.NotFound(w, r)
			return
		}
		ct := mime.TypeByExtension(path.Ext(clean))
		if ct == "" {
			ct = http.DetectContentType(data)
		}
		ServeBytes(w, r, ct, cacheControl, vary, data)
	})
}

// GzipMiddleware transparently compresses eligible text/web responses when the
// client advertises `gzip` in `Accept-Encoding`.
func GzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r == nil || r.Method == http.MethodHead || !acceptsGzip(r.Header.Get("Accept-Encoding")) || r.Header.Get("Range") != "" || strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			next.ServeHTTP(w, r)
			return
		}

		AddVaryToken(w.Header(), "Accept-Encoding")
		gw := &gzipResponseWriter{ResponseWriter: w}
		defer gw.close()
		next.ServeHTTP(gw, r)
	})
}

func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		name, params, hasParams := strings.Cut(part, ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		if !hasParams {
			return true
		}
		// Respect q=0 rejections per RFC 9110.
		rejected := false
		for _, param := range strings.Split(params, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				if q, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && q == 0 {
					rejected = true
				}
			}
		}
		if !rejected {
			return true
		}
	}
	return false
}

func isCompressibleContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mediaType = strings.ToLower(strings.TrimSpace(ct))
	}
	if strings.HasPrefix(mediaType, "text/") {
		if mediaType == "text/event-stream" {
			return false
		}
		return true
	}
	switch mediaType {
	case "application/javascript",
		"application/x-javascript",
		"application/json",
		"application/problem+json",
		"application/manifest+json",
		"image/svg+xml":
		return true
	default:
		return false
	}
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	wroteHeader bool
	bypass      bool
}

func (w *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *gzipResponseWriter) prepareHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	if status < http.StatusOK || status == http.StatusNoContent || status == http.StatusNotModified || w.Header().Get("Content-Encoding") != "" {
		w.bypass = true
		w.ResponseWriter.WriteHeader(status)
		return
	}
	ct := w.Header().Get("Content-Type")
	if !isCompressibleContentType(ct) {
		w.bypass = true
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.Header().Del("Content-Length")
	w.Header().Set("Content-Encoding", "gzip")
	AddVaryToken(w.Header(), "Accept-Encoding")
	gz := gzipWriterPool.Get().(*gzip.Writer)
	gz.Reset(w.ResponseWriter)
	w.gz = gz
	w.ResponseWriter.WriteHeader(status)
}

func (w *gzipResponseWriter) WriteHeader(status int) {
	w.prepareHeader(status)
}

func (w *gzipResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		if w.Header().Get("Content-Type") == "" && len(p) > 0 {
			w.Header().Set("Content-Type", http.DetectContentType(p))
		}
		w.prepareHeader(http.StatusOK)
	}
	if w.bypass || w.gz == nil {
		return w.ResponseWriter.Write(p)
	}
	return w.gz.Write(p)
}

func (w *gzipResponseWriter) Flush() {
	if w.gz != nil {
		_ = w.gz.Flush()
	}
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *gzipResponseWriter) close() {
	if w.gz != nil {
		_ = w.gz.Close()
		w.gz.Reset(io.Discard)
		gzipWriterPool.Put(w.gz)
		w.gz = nil
	}
}

// SecurityHeadersMiddleware injects baseline security headers before next runs.
func SecurityHeadersMiddleware(csp string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		SetSecurityHeaders(w.Header(), csp)
		next.ServeHTTP(w, r)
	})
}

// NoStoreIfUnset ensures unauthenticated/dynamic endpoints default to Cache-Control: no-store
// unless an explicit Cache-Control header was already configured.
func NoStoreIfUnset(w http.ResponseWriter) {
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
}

// BuildStrictDashboardCSP constructs a strict hash-based Content-Security-Policy
// using the SHA-256 hashes of the embedded inline scripts and app.js.
func BuildStrictDashboardCSP(scriptHashes []string) string {
	scriptSrc := "'self'"
	if len(scriptHashes) > 0 {
		scriptSrc += " " + strings.Join(scriptHashes, " ")
	}
	return fmt.Sprintf(
		"default-src 'self'; script-src %s; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
		scriptSrc,
	)
}
