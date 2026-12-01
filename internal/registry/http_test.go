package registry

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
)

func testServer(t *testing.T, hits *int32) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/npm/axios", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)
		io.WriteString(w, `{"name":"axios",
 "time":{"created":"2014-08-29T23:08:36.810Z","modified":"2026-03-31T00:00:00Z","1.7.9":"2024-12-04T07:38:12.000Z","1.8.0":"2026-03-31T10:00:00.000Z"},
 "versions":{"1.7.9":{"scripts":{"test":"jest"}},"1.8.0":{"scripts":{"postinstall":"node setup.js"},"deprecated":"use 1.8.1"}},
 "maintainers":[{"name":"a"},{"name":"b"}],
 "repository":{"type":"git","url":"git+https://github.com/axios/axios.git"}}`)
	})
	mux.HandleFunc("/npm/@scope%2Fpkg", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"time":{"1.0.0":"2026-01-01T00:00:00Z"},"versions":{"1.0.0":{}},"repository":"github:scope/pkg"}`)
	})
	mux.HandleFunc("/dl/downloads/point/last-week/axios", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"downloads":61000000,"package":"axios"}`)
	})
	mux.HandleFunc("/pypi/pypi/requests/json", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"info":{"project_urls":{"Source":"https://github.com/psf/requests"}},
 "releases":{"2.32.3":[{"packagetype":"sdist","upload_time_iso_8601":"2024-05-29T15:37:47.000Z"},{"packagetype":"bdist_wheel","upload_time_iso_8601":"2024-05-29T15:37:49.000Z"}],
             "0.0.1":[{"packagetype":"sdist","upload_time_iso_8601":"2011-02-14T00:00:00Z","yanked":true}]}}`)
	})
	mux.HandleFunc("/stats/api/packages/requests/recent", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"data":{"last_day":1,"last_month":3,"last_week":2}}`)
	})
	mux.HandleFunc("/osv/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), `"ecosystem":"npm"`) {
			t.Errorf("bad OSV body: %s", b)
		}
		io.WriteString(w, `{"results":[{"vulns":[{"id":"MAL-2026-1","modified":"x"},{"id":"GHSA-1"}]},{}]}`)
	})
	return httptest.NewServer(mux)
}

func client(srv *httptest.Server, cache string) *HTTP {
	h := NewHTTP(cache, "test")
	h.E = Endpoints{NPM: srv.URL + "/npm", NPMDownloads: srv.URL + "/dl", PyPI: srv.URL + "/pypi", PyPIStats: srv.URL + "/stats", OSV: srv.URL + "/osv"}
	return h
}

func TestNPM(t *testing.T) {
	var hits int32
	srv := testServer(t, &hits)
	defer srv.Close()
	h := client(srv, t.TempDir())
	p, err := h.Package(context.Background(), model.NPM, "axios")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Exists || p.Maintainers != 2 || p.WeeklyDownloads != 61000000 || !strings.Contains(p.RepoURL, "axios/axios") {
		t.Fatalf("metadata: %+v", p)
	}
	if p.Created.Year() != 2014 {
		t.Fatalf("created: %v", p.Created)
	}
	v := p.Versions["1.8.0"]
	if len(v.InstallScripts) != 1 || !strings.HasPrefix(v.InstallScripts[0], "postinstall") || v.Deprecated != "use 1.8.1" {
		t.Fatalf("1.8.0: %+v", v)
	}
	if len(p.Versions["1.7.9"].InstallScripts) != 0 {
		t.Fatal("test script is not an install hook")
	}
	if !p.Versions["1.8.0"].Published.Equal(time.Date(2026, 3, 31, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("published: %v", v.Published)
	}

	// Scoped names, string repository field, unknown downloads (404 -> 0).
	sp, err := h.Package(context.Background(), model.NPM, "@scope/pkg")
	if err != nil || !sp.Exists || sp.RepoURL != "github:scope/pkg" || sp.WeeklyDownloads != 0 {
		t.Fatalf("scoped: %+v %v", sp, err)
	}

	// Missing package.
	mp, err := h.Package(context.Background(), model.NPM, "does-not-exist-xyz")
	if err != nil || mp.Exists {
		t.Fatalf("missing: %+v %v", mp, err)
	}

	// Disk cache: a fresh client with the same cache dir does not hit the server.
	cache := t.TempDir()
	before := atomic.LoadInt32(&hits)
	if _, err := client(srv, cache).Package(context.Background(), model.NPM, "axios"); err != nil {
		t.Fatal(err)
	}
	if _, err := client(srv, cache).Package(context.Background(), model.NPM, "axios"); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&hits) - before; got != 1 {
		t.Fatalf("expected 1 network hit with cache, got %d", got)
	}
}

func TestPyPI(t *testing.T) {
	var hits int32
	srv := testServer(t, &hits)
	defer srv.Close()
	p, err := client(srv, "").Package(context.Background(), model.PyPI, "requests")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Exists || p.WeeklyDownloads != 2 || p.RepoURL != "https://github.com/psf/requests" || p.Created.Year() != 2011 {
		t.Fatalf("metadata: %+v", p)
	}
	if len(p.Versions["2.32.3"].InstallScripts) != 0 {
		t.Fatal("release with a wheel should not count as install script")
	}
	old := p.Versions["0.0.1"]
	if len(old.InstallScripts) != 1 || !old.Yanked {
		t.Fatalf("sdist-only yanked release: %+v", old)
	}
}

func TestOSV(t *testing.T) {
	var hits int32
	srv := testServer(t, &hits)
	defer srv.Close()
	pkgs := []model.Package{
		{Ecosystem: model.NPM, Name: "evil", Version: "1.0.0"},
		{Ecosystem: model.NPM, Name: "fine", Version: "2.0.0"},
	}
	advs, err := client(srv, "").Advisories(context.Background(), pkgs)
	if err != nil {
		t.Fatal(err)
	}
	a := advs["npm:evil@1.0.0"]
	if len(a) != 2 || !a[0].Malware || a[1].Malware {
		t.Fatalf("advisories: %+v", advs)
	}
	if len(advs["npm:fine@2.0.0"]) != 0 {
		t.Fatal("fine should have none")
	}
}

func TestRetriesThenFails(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&n, 1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	h := NewHTTP("", "test")
	h.E.NPM = srv.URL
	if _, err := h.Package(context.Background(), model.NPM, "x"); err == nil {
		t.Fatal("expected error")
	}
	if n != 3 {
		t.Fatalf("expected 3 attempts, got %d", n)
	}
}
