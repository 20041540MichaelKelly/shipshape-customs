package registry

import (
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// LoadFixture reads a JSON file describing registry responses, for
// reproducible demos, tests and air-gapped runs. Format:
//
//	{
//	  "packages": {
//	    "npm:axios": {
//	      "exists": true, "created": "2014-08-29T00:00:00Z",
//	      "weekly_downloads": 60000000, "maintainers": 3,
//	      "repo": "https://github.com/axios/axios",
//	      "versions": {"1.8.0": {"published": "...", "install_scripts": ["postinstall: node x.js"]}}
//	    }
//	  },
//	  "advisories": {"npm:evil@1.0.0": [{"id": "MAL-2026-1", "summary": "..."}]}
//	}
func LoadFixture(path string) (*Fake, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Packages map[string]struct {
			Exists          bool      `json:"exists"`
			Created         time.Time `json:"created"`
			WeeklyDownloads *int      `json:"weekly_downloads"`
			Maintainers     *int      `json:"maintainers"`
			Repo            string    `json:"repo"`
			Versions        map[string]struct {
				Published      time.Time `json:"published"`
				InstallScripts []string  `json:"install_scripts"`
				Deprecated     string    `json:"deprecated"`
				Yanked         bool      `json:"yanked"`
			} `json:"versions"`
		} `json:"packages"`
		Advisories map[string][]struct {
			ID      string `json:"id"`
			Summary string `json:"summary"`
		} `json:"advisories"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	f := &Fake{Packages: map[string]*Package{}, Advs: map[string][]Advisory{}}
	for k, p := range doc.Packages {
		pkg := &Package{Exists: p.Exists, Created: p.Created, RepoURL: p.Repo, WeeklyDownloads: -1, Maintainers: -1, Versions: map[string]Version{}}
		if p.WeeklyDownloads != nil {
			pkg.WeeklyDownloads = *p.WeeklyDownloads
		}
		if p.Maintainers != nil {
			pkg.Maintainers = *p.Maintainers
		}
		for v, meta := range p.Versions {
			pkg.Versions[v] = Version{Published: meta.Published, InstallScripts: meta.InstallScripts, Deprecated: meta.Deprecated, Yanked: meta.Yanked}
		}
		f.Packages[k] = pkg
	}
	for k, list := range doc.Advisories {
		for _, a := range list {
			f.Advs[k] = append(f.Advs[k], Advisory{ID: a.ID, Summary: a.Summary, Malware: len(a.ID) > 4 && a.ID[:4] == "MAL-"})
		}
	}
	return f, nil
}
