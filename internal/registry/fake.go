package registry

import (
	"context"
	"errors"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
)

// Fake is an in-memory Client for tests and offline demos.
type Fake struct {
	Packages map[string]*Package   // key: "npm:name"
	Advs     map[string][]Advisory // key: model.Package.ID()
	Fail     bool                  // every call returns an error
}

// ErrFake is returned when Fail is set.
var ErrFake = errors.New("registry unavailable (fake)")

func (f *Fake) Package(_ context.Context, eco, name string) (*Package, error) {
	if f.Fail {
		return nil, ErrFake
	}
	if p, ok := f.Packages[eco+":"+name]; ok {
		return p, nil
	}
	return &Package{Exists: false, Maintainers: -1, WeeklyDownloads: -1}, nil
}

func (f *Fake) Advisories(_ context.Context, pkgs []model.Package) (map[string][]Advisory, error) {
	if f.Fail {
		return nil, ErrFake
	}
	out := map[string][]Advisory{}
	for _, p := range pkgs {
		if a, ok := f.Advs[p.ID()]; ok {
			out[p.ID()] = a
		}
	}
	return out, nil
}
