package python

import (
	"sort"
	"strings"
	"testing"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
)

func ids(pkgs []model.Package) []string {
	var out []string
	for _, p := range pkgs {
		out = append(out, p.Name+"@"+p.Version)
	}
	sort.Strings(out)
	return out
}

func eq(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
}

func TestRequirements(t *testing.T) {
	data := []byte(`# app deps
-r base.txt
--index-url https://pypi.org/simple
Django==5.1.3
requests[socks]==2.32.3 ; python_version >= "3.9"
fastapi>=0.110
numpy==2.1.0 \
    --hash=sha256:aaaa \
    --hash=sha256:bbbb
git+https://github.com/org/repo.git#egg=thing
-e ./local
Flask_Login==0.6.3  # trailing comment
`)
	pk, err := Adapter{}.ParseLockfile("requirements.txt", data)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, ids(pk), []string{"django@5.1.3", "flask-login@0.6.3", "numpy@2.1.0", "requests@2.32.3"})
	for _, p := range pk {
		if p.Name == "numpy" && p.Integrity != "sha256:aaaa" {
			t.Fatalf("hash: %+v", p)
		}
	}
	names, _, _ := Adapter{}.ParseManifest("requirements.txt", data)
	sort.Strings(names)
	eq(t, names, []string{"django", "fastapi", "flask-login", "numpy", "requests"})
}

func TestPoetryAndUvLock(t *testing.T) {
	poetry := []byte(`[[package]]
name = "requests"
version = "2.32.3"
description = "HTTP"
files = [
    {file = "requests-2.32.3-py3-none-any.whl", hash = "sha256:cccc"},
]

[package.dependencies]
urllib3 = ">=1.21.1,<3"

[[package]]
name = "Urllib3"
version = "2.2.3"
`)
	pk, err := Adapter{}.ParseLockfile("poetry.lock", poetry)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, ids(pk), []string{"requests@2.32.3", "urllib3@2.2.3"})

	uv := []byte(`version = 1
requires-python = ">=3.12"

[[package]]
name = "my-app"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "httpx"
version = "0.28.1"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/httpx-0.28.1.tar.gz", hash = "sha256:dddd", size = 1 }
`)
	pk, err = Adapter{}.ParseLockfile("uv.lock", uv)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, ids(pk), []string{"httpx@0.28.1"})
	if pk[0].Integrity != "sha256:dddd" || pk[0].Resolved != "https://pypi.org/simple" {
		t.Fatalf("uv metadata: %+v", pk[0])
	}
}

func TestPipfileLock(t *testing.T) {
	data := []byte(`{"_meta": {}, "default": {"requests": {"version": "==2.32.3", "hashes": ["sha256:eeee"]}},
"develop": {"pytest": {"version": "==8.3.3"}}}`)
	pk, err := Adapter{}.ParseLockfile("Pipfile.lock", data)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, ids(pk), []string{"pytest@8.3.3", "requests@2.32.3"})
}

func TestPyproject(t *testing.T) {
	data := []byte(`[build-system]
requires = ["hatchling"]

[project]
name = "My_Service"
dependencies = [
  "fastapi>=0.115",
  "pydantic[email]~=2.9",   # comment
  'uvicorn',
]

[project.optional-dependencies]
dev = ["pytest", "ruff>=0.6"]

[dependency-groups]
test = ["coverage"]

[tool.poetry.dependencies]
python = "^3.12"
SQLAlchemy = "^2.0"

[tool.poetry.group.dev.dependencies]
black = "*"
`)
	names, own, err := Adapter{}.ParseManifest("pyproject.toml", data)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(names)
	eq(t, names, []string{"black", "coverage", "fastapi", "hatchling", "pydantic", "pytest", "ruff", "sqlalchemy", "uvicorn"})
	eq(t, own, []string{"my-service"})
}

func TestImports(t *testing.T) {
	src := []byte(`"""Service module.

Example:
    import not_real_docstring_example
"""
import os, sys
import numpy as np
import yaml
from PIL import Image
from fastpdf_render import render  # AI wrote this
from . import local_thing
from .utils import helper
from mypkg.sub import x
import google.protobuf.message
from __future__ import annotations
mod = importlib.import_module(name)
plugin = __import__("requests")
x = "import fake_in_string"
`)
	local := map[string]bool{"mypkg": true}
	imps := Adapter{}.ParseImports("svc/app.py", src, local)
	var pkgs, computed []string
	for _, im := range imps {
		if im.Computed {
			computed = append(computed, im.Module)
		} else {
			pkgs = append(pkgs, im.Package)
		}
	}
	sort.Strings(pkgs)
	eq(t, pkgs, []string{"fastpdf-render", "numpy", "pillow", "protobuf", "pyyaml", "requests"})
	eq(t, computed, []string{"name"})
	for _, im := range imps {
		if im.Package == "fastpdf-render" && im.Line != 10 {
			t.Fatalf("line %d", im.Line)
		}
	}
}

// An import can share its line with other code, and Python 3.15 lets it be lazy.
func TestImportsWithinALine(t *testing.T) {
	src := []byte(`import os; import one
x = "a; import not_this"; import two
try: import three
except ImportError: from four import y
if sys.version_info >= (3, 14): import annotationlib
lazy import five, compression.zstd
lazy from six_seven import z
lazy = {"import": 1}
from profiling import sampling
if TYPE_CHECKING: import eight
def f(): import nine; return nine
`)
	var got []string
	for _, im := range (Adapter{}).ParseImports("a.py", src, nil) {
		got = append(got, im.Module)
		if im.TypeOnly != (im.Module == "eight") {
			t.Errorf("%+v", im)
		}
	}
	eq(t, got, []string{"one", "two", "three", "four", "five", "six_seven", "eight", "nine"})
}

func TestNotebookImports(t *testing.T) {
	nb := []byte(`{"cells": [
  {"cell_type": "markdown", "source": ["import not_code\n"]},
  {"cell_type": "code", "source": ["!pip install pandas\n", "import pandas as pd\n", "import sklearn.linear_model"]}
]}`)
	imps := Adapter{}.ParseImports("analysis.ipynb", nb, nil)
	var pkgs []string
	for _, im := range imps {
		pkgs = append(pkgs, im.Package)
	}
	sort.Strings(pkgs)
	eq(t, pkgs, []string{"pandas", "scikit-learn"})
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{"Flask_Login": "flask-login", "zope.interface": "zope-interface", "A__B--c": "a-b-c"} {
		if got := (Adapter{}).Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestImportsForTypeCheckersAreMarked(t *testing.T) {
	src := `import typing as t
import requests

if t.TYPE_CHECKING:
    import typing_extensions as te

    from pandas import DataFrame
else:
    import numpy

class A:
    if TYPE_CHECKING:
        import scipy
    import yaml
`
	got := map[string]bool{}
	for _, im := range (Adapter{}).ParseImports("a.py", []byte(src), nil) {
		got[im.Package] = im.TypeOnly
	}
	want := map[string]bool{"requests": false, "typing-extensions": true, "pandas": true, "numpy": false, "scipy": true, "pyyaml": false}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: type only %v, want %v", k, got[k], v)
		}
	}
}

func TestScriptsThatListTheirPackages(t *testing.T) {
	src := "#!/usr/bin/env python3\n# /// script\n# requires-python = \">=3.11\"\n# dependencies = [\n#   \"Pydantic>=2.7\",\n#   'uvicorn[standard]',\n# ]\n#\n# [tool.uv]\n# x = [\"rich\"]\n# ///\nimport pydantic, uvicorn, rich\n"
	got := map[string]bool{}
	for _, im := range (Adapter{}).ParseImports("run.py", []byte(src), nil) {
		got[im.Package] = im.Listed
	}
	if !got["pydantic"] || !got["uvicorn"] || got["rich"] || len(got) != 3 {
		t.Errorf("%v", got)
	}
	for _, im := range (Adapter{}).ParseImports("run.py", []byte("x = 1\nimport pydantic\n"), nil) {
		if im.Listed {
			t.Error("nothing lists it")
		}
	}
}
