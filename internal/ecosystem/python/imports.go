package python

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
)

func (Adapter) IsSource(p string) bool {
	return strings.HasSuffix(p, ".py") || strings.HasSuffix(p, ".pyw") || strings.HasSuffix(p, ".ipynb")
}

var (
	reImport     = regexp.MustCompile(`^\s*(?:lazy\s+)?import\s+(.+)$`) // lazy: new in Python 3.15
	reFrom       = regexp.MustCompile(`^\s*(?:lazy\s+)?from\s+([A-Za-z_][\w.]*)\s+import\b`)
	reTypeGuard  = regexp.MustCompile(`^(\s*)if\s+(?:\w+\.)*TYPE_CHECKING\s*:`)
	reOneLine    = regexp.MustCompile(`^\s*(?:(?:try|else|finally)\s*|(?:if|elif|while|for|with|except|def|class|async)\b.*):\s*((?:lazy\s+)?(?:import|from)\s.*)$`)
	reDunder     = regexp.MustCompile(`\b__import__\s*\(\s*([^,)]+)`)
	reImportlib  = regexp.MustCompile(`\bimportlib\.import_module\s*\(\s*([^,)]+)`)
	reStrLiteral = regexp.MustCompile(`^(?:[rRbBuU]{0,2})(['"])([A-Za-z_][\w.]*)['"]$`)
)

// ParseImports finds third-party imports in Python source or a notebook.
func (a Adapter) ParseImports(p string, data []byte, local map[string]bool) []model.Import {
	lines := sourceLines(p, data)
	var out []model.Import
	listed := a.listed(string(data))
	guard := -1 // how far an open "if TYPE_CHECKING:" is indented
	add := func(module string, line int) {
		top := strings.Split(module, ".")[0]
		if top == "" || top == "__future__" || stdlib[top] || local[top] || local[strings.ToLower(top)] {
			return
		}
		pkg := PackageFor(top)
		out = append(out, model.Import{Ecosystem: model.PyPI, Module: module, Package: pkg, File: p, Line: line, TypeOnly: guard >= 0, Listed: listed[a.Normalize(pkg)]})
	}
	inDoc := ""
	for i, raw := range lines {
		n := i + 1
		code := raw
		// Track triple-quoted strings so docstring examples are not read as imports.
		if inDoc != "" {
			if j := strings.Index(code, inDoc); j >= 0 {
				code = code[j+3:]
				inDoc = ""
			} else {
				continue
			}
		}
		code = stripPyComment(code)
		for _, q := range []string{`"""`, `'''`} {
			if c := strings.Count(code, q); c%2 == 1 {
				code = code[:strings.Index(code, q)]
				inDoc = q
				break
			}
		}
		if in := len(code) - len(strings.TrimLeft(code, " \t")); strings.TrimSpace(code) != "" && in <= guard {
			guard = -1
		}
		if m := reTypeGuard.FindStringSubmatch(code); m != nil && guard < 0 {
			guard = len(m[1])
		}
		for _, s := range statements(code) {
			if m := reOneLine.FindStringSubmatch(s); m != nil {
				s = m[1]
			}
			if m := reFrom.FindStringSubmatch(s); m != nil {
				add(m[1], n)
			} else if m := reImport.FindStringSubmatch(s); m != nil {
				for _, part := range strings.Split(m[1], ",") {
					mod := strings.TrimSpace(strings.Split(strings.TrimSpace(part), " as ")[0])
					mod = strings.Trim(mod, "() \\")
					if mod != "" {
						add(mod, n)
					}
				}
			}
		}
		for _, re := range []*regexp.Regexp{reDunder, reImportlib} {
			for _, m := range re.FindAllStringSubmatch(code, -1) {
				arg := strings.TrimSpace(m[1])
				if lit := reStrLiteral.FindStringSubmatch(arg); lit != nil {
					add(lit[2], n)
				} else {
					out = append(out, model.Import{Ecosystem: model.PyPI, Module: arg, File: p, Line: n, Computed: true})
				}
			}
		}
	}
	return out
}

var (
	reScript = regexp.MustCompile(`(?m)^# /// script[ \t]*\r?\n((?:#(?: .*)?\r?\n)*?)# ///[ \t]*\r?$`)
	reNeeds  = regexp.MustCompile(`(?s)(?:^|\n)dependencies\s*=\s*\[(.*?)\n?\]\s*(?:\n|$)`)
)

// listed returns the packages a script says it needs in a comment at its top
// (PEP 723). uv, pipx and others install them when they run it.
func (a Adapter) listed(src string) map[string]bool {
	out := map[string]bool{}
	m := reScript.FindStringSubmatch(src)
	if m == nil {
		return out
	}
	var toml []string
	for _, l := range strings.Split(m[1], "\n") {
		toml = append(toml, strings.TrimPrefix(strings.TrimPrefix(strings.TrimRight(l, "\r"), "#"), " "))
	}
	if d := reNeeds.FindStringSubmatch(strings.Join(toml, "\n")); d != nil {
		for _, q := range depString.FindAllStringSubmatch(d[1], -1) {
			out[a.Normalize(first(q[1], q[2]))] = true
		}
	}
	return out
}

// sourceLines returns the code lines of a .py file, or the code-cell lines of a notebook
// (numbered in order across cells, which is what reviewers see in a diff viewer).
func sourceLines(p string, data []byte) []string {
	if !strings.HasSuffix(p, ".ipynb") {
		return strings.Split(string(data), "\n")
	}
	var nb struct {
		Cells []struct {
			CellType string          `json:"cell_type"`
			Source   json.RawMessage `json:"source"`
		} `json:"cells"`
	}
	if json.Unmarshal(data, &nb) != nil {
		return nil
	}
	var lines []string
	for _, c := range nb.Cells {
		if c.CellType != "code" {
			continue
		}
		var parts []string
		if json.Unmarshal(c.Source, &parts) != nil {
			var s string
			if json.Unmarshal(c.Source, &s) == nil {
				parts = []string{s}
			}
		}
		for _, l := range strings.Split(strings.Join(parts, ""), "\n") {
			if strings.HasPrefix(strings.TrimSpace(l), "!") || strings.HasPrefix(strings.TrimSpace(l), "%") {
				l = "" // shell and magic lines
			}
			lines = append(lines, l)
		}
	}
	return lines
}

// statements splits a line at the semicolons that are not inside a string.
func statements(s string) (out []string) {
	from, in := 0, byte(0)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case in != 0 && c == '\\':
			i++
		case in != 0:
			if c == in {
				in = 0
			}
		case c == '\'' || c == '"':
			in = c
		case c == ';':
			out = append(out, s[from:i])
			from = i + 1
		}
	}
	return append(out, s[from:])
}

func stripPyComment(s string) string {
	inS, inD := false, false
	for i, c := range s {
		switch c {
		case '\'':
			if !inD {
				inS = !inS
			}
		case '"':
			if !inS {
				inD = !inD
			}
		case '#':
			if !inS && !inD {
				return s[:i]
			}
		}
	}
	return s
}

// PackageFor maps a top-level import name to the PyPI distribution that usually
// provides it. Unknown names map to themselves (normalised).
func PackageFor(module string) string {
	if p, ok := moduleToPackage[module]; ok {
		return p
	}
	return Adapter{}.Normalize(module)
}

// KnownMapping reports whether the module has an entry in the import-name table,
// meaning a missing PyPI project under the module's own name is expected.
func KnownMapping(module string) bool { _, ok := moduleToPackage[module]; return ok }

// moduleToPackage covers popular packages whose import name differs from their
// PyPI name. Values are PEP 503-normalised.
var moduleToPackage = map[string]string{
	"yaml": "pyyaml", "cv2": "opencv-python", "PIL": "pillow", "sklearn": "scikit-learn",
	"skimage": "scikit-image", "bs4": "beautifulsoup4", "dateutil": "python-dateutil",
	"dotenv": "python-dotenv", "jwt": "pyjwt", "jose": "python-jose", "magic": "python-magic",
	"multipart": "python-multipart", "docx": "python-docx", "pptx": "python-pptx",
	"Crypto": "pycryptodome", "Cryptodome": "pycryptodomex", "OpenSSL": "pyopenssl",
	"serial": "pyserial", "usb": "pyusb", "zmq": "pyzmq", "git": "gitpython", "github": "pygithub",
	"gitlab": "python-gitlab", "telegram": "python-telegram-bot", "discord": "discord-py",
	"google": "protobuf", "grpc": "grpcio", "attr": "attrs", "pkg_resources": "setuptools",
	"setuptools": "setuptools", "MySQLdb": "mysqlclient", "psycopg2": "psycopg2-binary",
	"psycopg": "psycopg", "mysql": "mysql-connector-python", "ldap": "python-ldap",
	"Levenshtein": "levenshtein", "fitz": "pymupdf", "win32api": "pywin32", "win32con": "pywin32",
	"pythoncom": "pywin32", "wx": "wxpython", "gi": "pygobject", "cairo": "pycairo",
	"OpenGL": "pyopengl", "sentencepiece": "sentencepiece", "tensorflow": "tensorflow",
	"torch": "torch", "faiss": "faiss-cpu", "lxml": "lxml", "markdown": "markdown",
	"Bio": "biopython", "nacl": "pynacl", "socks": "pysocks", "dns": "dnspython",
	"jinja2": "jinja2", "markupsafe": "markupsafe", "slugify": "python-slugify",
	"stripe": "stripe", "boto3": "boto3", "botocore": "botocore", "azure": "azure-core",
	"googleapiclient": "google-api-python-client", "firebase_admin": "firebase-admin",
	"jupyter_core": "jupyter-core", "IPython": "ipython", "ipykernel": "ipykernel",
	"pydantic_settings": "pydantic-settings", "typing_extensions": "typing-extensions",
	"importlib_metadata": "importlib-metadata", "ruamel": "ruamel-yaml", "websocket": "websocket-client",
	"Xlib": "python-xlib", "speech_recognition": "speechrecognition", "pyautogui": "pyautogui",
	"kafka": "kafka-python", "snappy": "python-snappy", "consul": "python-consul",
	"memcache": "python-memcached", "rest_framework": "djangorestframework",
	"corsheaders": "django-cors-headers", "debug_toolbar": "django-debug-toolbar",
	"environ": "django-environ", "allauth": "django-allauth", "storages": "django-storages",
	"flask_sqlalchemy": "flask-sqlalchemy", "flask_cors": "flask-cors", "flask_login": "flask-login",
	"flask_migrate": "flask-migrate", "flask_wtf": "flask-wtf", "sqlalchemy": "sqlalchemy",
	"tree_sitter": "tree-sitter", "llama_cpp": "llama-cpp-python", "langchain_core": "langchain-core",
	"langchain_community": "langchain-community", "langchain_openai": "langchain-openai",
	"sentence_transformers": "sentence-transformers", "huggingface_hub": "huggingface-hub",
	"charset_normalizer": "charset-normalizer", "email_validator": "email-validator",
}

// stdlib is sys.stdlib_module_names for Python 3.13 (public names), the modules
// new in 3.14 and 3.15, and those removed in 3.12/3.13 that older code still imports.
var stdlib = toSet(`annotationlib compression profiling abc antigravity argparse array ast asyncio atexit base64 bdb binascii bisect builtins bz2 cProfile
calendar cmath cmd code codecs codeop collections colorsys compileall concurrent configparser contextlib contextvars
copy copyreg csv ctypes curses dataclasses datetime dbm decimal difflib dis doctest email encodings ensurepip enum
errno faulthandler fcntl filecmp fileinput fnmatch fractions ftplib functools gc genericpath getopt getpass gettext
glob graphlib grp gzip hashlib heapq hmac html http idlelib imaplib importlib inspect io ipaddress itertools json
keyword linecache locale logging lzma mailbox marshal math mimetypes mmap modulefinder msvcrt multiprocessing netrc
nt ntpath nturl2path numbers opcode operator optparse os pathlib pdb pickle pickletools pkgutil platform plistlib
poplib posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc pydoc_data pyexpat queue quopri random
re readline reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex shutil signal site smtplib
socket socketserver sqlite3 sre_compile sre_constants sre_parse ssl stat statistics string stringprep struct
subprocess symtable sys sysconfig syslog tabnanny tarfile tempfile termios textwrap this threading time timeit
tkinter token tokenize tomllib trace traceback tracemalloc tty turtle turtledemo types typing unicodedata unittest
urllib uuid venv warnings wave weakref webbrowser winreg winsound wsgiref xml xmlrpc zipapp zipfile zipimport zlib
zoneinfo asynchat asyncore distutils imp smtpd aifc audioop cgi cgitb chunk crypt imghdr mailcap msilib nis nntplib
ossaudiodev pipes sndhdr spwd sunau telnetlib uu xdrlib lib2to3 __main__`)

func toSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}
