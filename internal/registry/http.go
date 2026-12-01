package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
)

// Endpoints can be pointed at mirrors (or a test server).
type Endpoints struct {
	NPM          string // https://registry.npmjs.org
	NPMDownloads string // https://api.npmjs.org
	PyPI         string // https://pypi.org
	PyPIStats    string // https://pypistats.org
	OSV          string // https://api.osv.dev
}

// DefaultEndpoints returns the public endpoints, overridable with
// CUSTOMS_NPM_REGISTRY, CUSTOMS_PYPI_URL and CUSTOMS_OSV_URL.
func DefaultEndpoints() Endpoints {
	return Endpoints{
		NPM:          env("CUSTOMS_NPM_REGISTRY", "https://registry.npmjs.org"),
		NPMDownloads: env("CUSTOMS_NPM_DOWNLOADS_URL", "https://api.npmjs.org"),
		PyPI:         env("CUSTOMS_PYPI_URL", "https://pypi.org"),
		PyPIStats:    env("CUSTOMS_PYPISTATS_URL", "https://pypistats.org"),
		OSV:          env("CUSTOMS_OSV_URL", "https://api.osv.dev"),
	}
}

func env(k, def string) string {
	if v := strings.TrimRight(os.Getenv(k), "/"); v != "" {
		return v
	}
	return def
}

// HTTP is the real registry client.
type HTTP struct {
	E        Endpoints
	Client   *http.Client
	CacheDir string        // "" disables the disk cache
	TTL      time.Duration // how long cached responses stay fresh
	UA       string

	mu   sync.Mutex
	mem  map[string]*Package
	errs map[string]error
}

// NewHTTP builds a client with sensible defaults.
func NewHTTP(cacheDir, version string) *HTTP {
	return &HTTP{
		E:        DefaultEndpoints(),
		Client:   &http.Client{Timeout: 30 * time.Second},
		CacheDir: cacheDir,
		TTL:      time.Hour,
		UA:       "shipshape-customs/" + version + " (+https://github.com/20041540MichaelKelly/shipshape-customs)",
		mem:      map[string]*Package{},
		errs:     map[string]error{},
	}
}

var errNotFound = errors.New("not found")

const maxBody = 200 << 20 // some npm documents are very large

// get fetches a URL (GET, or POST when body != nil), using the disk cache.
func (h *HTTP) get(ctx context.Context, u string, body []byte) ([]byte, error) {
	key := u
	if body != nil {
		key += "\n" + string(body)
	}
	sum := sha256.Sum256([]byte(key))
	cacheFile := ""
	if h.CacheDir != "" {
		cacheFile = filepath.Join(h.CacheDir, hex.EncodeToString(sum[:16])+".json")
		if st, err := os.Stat(cacheFile); err == nil && time.Since(st.ModTime()) < h.TTL {
			if b, err := os.ReadFile(cacheFile); err == nil {
				if string(b) == "404" {
					return nil, errNotFound
				}
				return b, nil
			}
		}
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 700 * time.Millisecond):
			}
		}
		method := http.MethodGet
		var rd io.Reader
		if body != nil {
			method = http.MethodPost
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rd)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", h.UA)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := h.Client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		resp.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		switch {
		case resp.StatusCode == http.StatusNotFound:
			h.store(cacheFile, []byte("404"))
			return nil, errNotFound
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			lastErr = fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
			continue
		case resp.StatusCode >= 300:
			return nil, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
		}
		h.store(cacheFile, b)
		return b, nil
	}
	return nil, lastErr
}

func (h *HTTP) store(file string, b []byte) {
	if file == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(file), 0o755)
	tmp := file + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		_ = os.Rename(tmp, file)
	}
}

// Package returns metadata for one package, memoised for the run.
func (h *HTTP) Package(ctx context.Context, eco, name string) (*Package, error) {
	k := eco + ":" + name
	h.mu.Lock()
	if p, ok := h.mem[k]; ok {
		h.mu.Unlock()
		return p, nil
	}
	if err, ok := h.errs[k]; ok {
		h.mu.Unlock()
		return nil, err
	}
	h.mu.Unlock()

	var p *Package
	var err error
	switch eco {
	case model.NPM:
		p, err = h.npm(ctx, name)
	case model.PyPI:
		p, err = h.pypi(ctx, name)
	default:
		err = fmt.Errorf("unsupported ecosystem %q", eco)
	}
	h.mu.Lock()
	if err != nil {
		h.errs[k] = err
	} else {
		h.mem[k] = p
	}
	h.mu.Unlock()
	return p, err
}

// ---- npm ----

type npmDoc struct {
	Time        map[string]json.RawMessage `json:"time"`
	Versions    map[string]npmVersion      `json:"versions"`
	Maintainers []json.RawMessage          `json:"maintainers"`
	Repository  json.RawMessage            `json:"repository"`
}

type npmVersion struct {
	Scripts    map[string]string `json:"scripts"`
	Deprecated json.RawMessage   `json:"deprecated"`
}

func npmPath(name string) string {
	// Scoped names keep the "@" and encode the slash.
	return strings.Replace(url.PathEscape(name), "%40", "@", 1)
}

func (h *HTTP) npm(ctx context.Context, name string) (*Package, error) {
	b, err := h.get(ctx, h.E.NPM+"/"+npmPath(name), nil)
	if errors.Is(err, errNotFound) {
		return &Package{Exists: false, Maintainers: -1, WeeklyDownloads: -1}, nil
	}
	if err != nil {
		return nil, err
	}
	var d npmDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("npm %s: %w", name, err)
	}
	p := &Package{Exists: len(d.Versions) > 0, Maintainers: len(d.Maintainers), WeeklyDownloads: -1, Versions: map[string]Version{}}
	if c, ok := d.Time["created"]; ok {
		p.Created = parseTime(c)
	}
	for v, meta := range d.Versions {
		ver := Version{}
		if t, ok := d.Time[v]; ok {
			ver.Published = parseTime(t)
		}
		for _, hook := range []string{"preinstall", "install", "postinstall"} {
			if s, ok := meta.Scripts[hook]; ok && strings.TrimSpace(s) != "" {
				ver.InstallScripts = append(ver.InstallScripts, hook+": "+s)
			}
		}
		var dep string
		if json.Unmarshal(meta.Deprecated, &dep) == nil {
			ver.Deprecated = dep
		}
		p.Versions[v] = ver
	}
	p.RepoURL = repoURL(d.Repository)
	if p.Created.IsZero() {
		for _, v := range p.Versions {
			if !v.Published.IsZero() && (p.Created.IsZero() || v.Published.Before(p.Created)) {
				p.Created = v.Published
			}
		}
	}
	if p.Exists {
		if db, err := h.get(ctx, h.E.NPMDownloads+"/downloads/point/last-week/"+name, nil); err == nil {
			var dl struct {
				Downloads int `json:"downloads"`
			}
			if json.Unmarshal(db, &dl) == nil {
				p.WeeklyDownloads = dl.Downloads
			}
		} else if errors.Is(err, errNotFound) {
			p.WeeklyDownloads = 0
		}
	}
	return p, nil
}

func repoURL(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(raw, &o) == nil {
		return o.URL
	}
	return ""
}

func parseTime(raw json.RawMessage) time.Time {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// ---- PyPI ----

type pypiDoc struct {
	Info struct {
		HomePage    string            `json:"home_page"`
		ProjectURLs map[string]string `json:"project_urls"`
		Maintainer  string            `json:"maintainer"`
		Author      string            `json:"author"`
	} `json:"info"`
	Releases map[string][]struct {
		PackageType string `json:"packagetype"`
		Uploaded    string `json:"upload_time_iso_8601"`
		Yanked      bool   `json:"yanked"`
	} `json:"releases"`
}

func (h *HTTP) pypi(ctx context.Context, name string) (*Package, error) {
	b, err := h.get(ctx, h.E.PyPI+"/pypi/"+url.PathEscape(name)+"/json", nil)
	if errors.Is(err, errNotFound) {
		return &Package{Exists: false, Maintainers: -1, WeeklyDownloads: -1}, nil
	}
	if err != nil {
		return nil, err
	}
	var d pypiDoc
	if err := json.Unmarshal(b, &d); err != nil {
		return nil, fmt.Errorf("pypi %s: %w", name, err)
	}
	p := &Package{Exists: true, Maintainers: -1, WeeklyDownloads: -1, Versions: map[string]Version{}}
	for v, files := range d.Releases {
		ver := Version{}
		hasWheel, yanked := false, len(files) > 0
		for _, f := range files {
			t, _ := time.Parse(time.RFC3339Nano, f.Uploaded)
			if !t.IsZero() && (ver.Published.IsZero() || t.Before(ver.Published)) {
				ver.Published = t
			}
			if f.PackageType == "bdist_wheel" {
				hasWheel = true
			}
			if !f.Yanked {
				yanked = false
			}
		}
		ver.Yanked = yanked
		if len(files) > 0 && !hasWheel {
			ver.InstallScripts = []string{"setup.py (source-only release: pip runs its build code on install)"}
		}
		p.Versions[v] = ver
		if !ver.Published.IsZero() && (p.Created.IsZero() || ver.Published.Before(p.Created)) {
			p.Created = ver.Published
		}
	}
	for k, u := range d.Info.ProjectURLs {
		lk := strings.ToLower(k)
		if strings.Contains(u, "github.com") || strings.Contains(u, "gitlab.com") || lk == "source" || lk == "repository" || lk == "source code" {
			p.RepoURL = u
			break
		}
	}
	if p.RepoURL == "" && (strings.Contains(d.Info.HomePage, "github.com") || strings.Contains(d.Info.HomePage, "gitlab.com")) {
		p.RepoURL = d.Info.HomePage
	}
	if db, err := h.get(ctx, h.E.PyPIStats+"/api/packages/"+url.PathEscape(name)+"/recent", nil); err == nil {
		var st struct {
			Data struct {
				LastWeek int `json:"last_week"`
			} `json:"data"`
		}
		if json.Unmarshal(db, &st) == nil {
			p.WeeklyDownloads = st.Data.LastWeek
		}
	} else if errors.Is(err, errNotFound) {
		p.WeeklyDownloads = 0
	}
	return p, nil
}

// ---- OSV ----

var osvEcosystem = map[string]string{model.NPM: "npm", model.PyPI: "PyPI"}

func (h *HTTP) Advisories(ctx context.Context, pkgs []model.Package) (map[string][]Advisory, error) {
	out := map[string][]Advisory{}
	type query struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Version string `json:"version"`
	}
	var batch []model.Package
	for _, p := range pkgs {
		if osvEcosystem[p.Ecosystem] != "" && p.Version != "" {
			batch = append(batch, p)
		}
	}
	for start := 0; start < len(batch); start += 500 {
		end := min(start+500, len(batch))
		var qs []query
		for _, p := range batch[start:end] {
			var q query
			q.Package.Name = p.Name
			q.Package.Ecosystem = osvEcosystem[p.Ecosystem]
			q.Version = p.Version
			qs = append(qs, q)
		}
		body, _ := json.Marshal(map[string]any{"queries": qs})
		b, err := h.get(ctx, h.E.OSV+"/v1/querybatch", body)
		if err != nil {
			return out, err
		}
		var resp struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
			} `json:"results"`
		}
		if err := json.Unmarshal(b, &resp); err != nil {
			return out, err
		}
		for i, r := range resp.Results {
			if i >= end-start {
				break
			}
			p := batch[start+i]
			for _, v := range r.Vulns {
				out[p.ID()] = append(out[p.ID()], Advisory{ID: v.ID, Malware: strings.HasPrefix(v.ID, "MAL-")})
			}
		}
	}
	return out, nil
}
