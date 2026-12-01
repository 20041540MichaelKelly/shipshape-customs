// Package registry fetches package metadata from npm, PyPI and OSV.
//
// Everything is plain HTTPS to public APIs, cached on disk, so Customs needs
// no server of its own.
package registry

import (
	"context"
	"time"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
)

// Version is metadata for one published version.
type Version struct {
	Published time.Time
	// InstallScripts lists lifecycle hooks that run on install (npm preinstall/
	// install/postinstall) or "setup.py" for a PyPI release with no wheels,
	// which runs arbitrary code when pip builds it.
	InstallScripts []string
	Deprecated     string
	Yanked         bool
}

// Package is registry metadata for one package name.
type Package struct {
	Exists          bool
	Created         time.Time // first publish
	Maintainers     int       // -1 when the registry does not say
	RepoURL         string
	WeeklyDownloads int // -1 when unknown
	Versions        map[string]Version
}

// Advisory is an OSV record affecting a specific version.
type Advisory struct {
	ID      string
	Summary string
	Malware bool // OSV "MAL-" records: the package or version is malicious
}

// Client is what the checks need from the outside world. Tests use a fake.
type Client interface {
	Package(ctx context.Context, ecosystem, name string) (*Package, error)
	// Advisories returns OSV advisories keyed by model.Package.ID().
	Advisories(ctx context.Context, pkgs []model.Package) (map[string][]Advisory, error)
}
