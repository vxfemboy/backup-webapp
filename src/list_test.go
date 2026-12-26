package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	ginrender "github.com/gin-gonic/gin/render"
)

type disconnectedListWriter struct{ gin.ResponseWriter }

func (w disconnectedListWriter) Write(p []byte) (int, error) {
	if w.Written() {
		return 0, io.ErrClosedPipe
	}
	return w.ResponseWriter.Write(p)
}

func TestBackupListCompression(t *testing.T) {
	old := config.Backup.StoragePath
	t.Cleanup(func() { config.Backup.StoragePath = old })
	dir := t.TempDir()
	config.Backup.StoragePath = dir

	render := func(offers ...string) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		c, router := gin.CreateTestContext(rec)
		router.LoadHTMLFiles("../templates/list.html")
		c.Request = httptest.NewRequest(http.MethodGet, "/backup/", nil)
		c.Request.Header["Accept-Encoding"] = offers
		c.Header("Vary", "Origin")
		original := c.Writer
		handleBackupList(c)
		if c.Writer != original || len(c.Errors) != 0 || rec.Code != http.StatusOK {
			t.Fatalf("render %v: status %d, errors %v", offers, rec.Code, c.Errors)
		}
		return rec
	}
	if render("gzip").Header().Get("Content-Encoding") != "" {
		t.Fatal("compressed empty list")
	}
	for i := range 99 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("backup-%d.tar.gz", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if render("gzip").Header().Get("Content-Encoding") != "" {
		t.Fatal("compressed small list")
	}
	if err := os.WriteFile(filepath.Join(dir, "あ & l'été.tar.gz"), nil, 0600); err != nil {
		t.Fatal(err)
	}

	plain := render()
	for _, offers := range [][]string{{"br, *"}, {"gzip;q=0"}, {"gzip;q=1"}, {"gzip; q=oops"}, {"gzip", "gzip"}, {"gzip, GZip;q=0"}} {
		rec := render(offers...)
		if rec.Header().Get("Content-Encoding") != "" || !bytes.Equal(rec.Body.Bytes(), plain.Body.Bytes()) {
			t.Fatalf("unexpected compression for %v", offers)
		}
	}
	compressed := render("br", "deflate, GZip ")
	for _, rec := range []*httptest.ResponseRecorder{plain, compressed} {
		if got := strings.Join(rec.Header().Values("Vary"), ","); got != "Origin,Accept-Encoding" {
			t.Fatalf("Vary = %q", got)
		}
	}
	if compressed.Header().Get("Content-Encoding") != "gzip" || compressed.Body.Len() >= plain.Body.Len() {
		t.Fatal("expected a smaller gzip response")
	}
	gz, err := gzip.NewReader(compressed.Body)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	if html, err := io.ReadAll(gz); err != nil || !bytes.Equal(html, plain.Body.Bytes()) {
		t.Fatalf("decoded list did not match: %v", err)
	}

	c, router := gin.CreateTestContext(httptest.NewRecorder())
	router.LoadHTMLFiles("../templates/list.html")
	c.Request = httptest.NewRequest(http.MethodGet, "/backup/", nil)
	c.Request.Header.Set("Accept-Encoding", "gzip")
	writer := disconnectedListWriter{c.Writer}
	c.Writer = writer
	handleBackupList(c)
	if c.Writer != writer || !c.IsAborted() || len(c.Errors) == 0 || c.Errors.Last().Err != io.ErrClosedPipe {
		t.Fatal("failed to report disconnected writer")
	}

	t.Run("missing template", func(t *testing.T) {
		router := gin.New()
		router.Use(gin.RecoveryWithWriter(io.Discard))
		router.HTMLRender = ginrender.HTMLDebug{Files: []string{filepath.Join(dir, "missing.html")}}
		router.GET("/backup/", handleBackupList)
		req := httptest.NewRequest(http.MethodGet, "/backup/", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError || rec.Header().Get("Content-Encoding") != "" || rec.Body.Len() != 0 {
			t.Fatalf("expected recovery without a gzip stream, got %d and %d bytes", rec.Code, rec.Body.Len())
		}
	})

	config.Backup.StoragePath = filepath.Join(dir, "missing")
	rec := httptest.NewRecorder()
	c, _ = gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/backup/", nil)
	c.Request.Header.Set("Accept-Encoding", "gzip")
	handleBackupList(c)
	if rec.Code != http.StatusInternalServerError || rec.Header().Get("Content-Encoding") != "" || !json.Valid(rec.Body.Bytes()) {
		t.Fatal("expected uncompressed JSON for a missing directory")
	}
}

func TestGzipListWriterString(t *testing.T) {
	gz := gzip.NewWriter(io.Discard)
	writer := gzipListWriter{gz: gz}
	if n, err := writer.WriteString("list"); err != nil || n != 4 {
		t.Fatalf("string write: %d, %v", n, err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
}
