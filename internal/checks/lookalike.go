package checks

import (
	"strings"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/model"
)

// popular holds widely used package names per ecosystem. A new package whose
// name is one or two edits away from one of these is a typosquat suspect.
var popular = map[string][]string{
	model.NPM: strings.Fields(`react react-dom next vue angular svelte express lodash axios moment dayjs
chalk commander debug uuid dotenv cors body-parser jsonwebtoken bcrypt bcryptjs mongoose mongodb mysql mysql2 pg
redis ioredis sequelize prisma typeorm knex socket.io ws webpack vite rollup esbuild babel-core typescript
ts-node eslint prettier jest mocha chai sinon vitest cypress playwright puppeteer nodemon concurrently
rimraf glob minimist yargs inquirer ora tslib rxjs zod yup joi ajv classnames clsx tailwindcss postcss
autoprefixer sass styled-components emotion redux react-redux zustand mobx react-router react-router-dom
swr graphql apollo-server apollo-client node-fetch cross-fetch got request superagent cheerio jquery
underscore ramda immer date-fns luxon validator multer formidable sharp jimp nodemailer passport helmet
morgan winston pino bluebird async semver fs-extra mkdirp chokidar colors shelljs execa cross-env
http-proxy-middleware compression cookie-parser express-session aws-sdk firebase stripe openai
react-native expo electron three d3 chart.js lodash.merge core-js regenerator-runtime typescript-eslint
vue-router pinia nuxt next-auth @tanstack/react-query gatsby remix astro solid-js preact web3 ethers ua-parser-js coa rc node-ipc
event-stream colors faker eslint-scope tinycolor2 nx`),
	model.PyPI: strings.Fields(`requests numpy pandas scipy matplotlib seaborn scikit-learn tensorflow torch
keras flask django fastapi uvicorn gunicorn pydantic sqlalchemy alembic psycopg2 psycopg2-binary pymysql
redis celery boto3 botocore pyyaml python-dotenv click typer rich tqdm pytest pytest-cov tox black
flake8 mypy pylint isort setuptools wheel pip virtualenv poetry jinja2 markupsafe werkzeug itsdangerous
beautifulsoup4 lxml selenium scrapy pillow opencv-python openai anthropic langchain transformers
tokenizers huggingface-hub datasets nltk spacy gensim xgboost lightgbm catboost statsmodels sympy
networkx plotly dash streamlit gradio jupyter notebook ipython ipykernel httpx aiohttp urllib3
certifi idna charset-normalizer chardet six attrs cryptography pyjwt paramiko fabric pyopenssl
python-dateutil pytz arrow pendulum colorama termcolor loguru structlog sentry-sdk protobuf grpcio
docker kubernetes pymongo motor elasticsearch websockets twisted tornado pyserial pygame kivy`),
}

// lookalike reports a popular package that name imitates, and how.
// kind is "typo" (edit distance or separators) or "combo" (popular name plus extra words).
func lookalike(eco, name string) (match, kind string) {
	n := strings.ToLower(name)
	bare := n
	if strings.HasPrefix(n, "@") {
		if i := strings.Index(n, "/"); i > 0 {
			bare = n[i+1:]
		}
	}
	for _, p := range popular[eco] {
		if p == n {
			return "", "" // it IS the popular package
		}
	}
	for _, p := range popular[eco] {
		if len(p) < 4 {
			continue
		}
		if bare == p {
			// Scoped copies of a popular unscoped name: @evil/lodash (but not @types/lodash)
			if n != p && !strings.HasPrefix(n, "@types/") {
				return p, "typo"
			}
			continue
		}
		if squash(bare) == squash(p) {
			return p, "typo"
		}
		limit := 1
		if len(p) >= 9 {
			limit = 2
		}
		if abs(len(bare)-len(p)) <= limit && osa(bare, p) <= limit {
			return p, "typo"
		}
	}
	for _, p := range popular[eco] {
		if len(p) < 5 {
			continue
		}
		if strings.HasPrefix(bare, p+"-") || strings.HasSuffix(bare, "-"+p) || strings.Contains(bare, "-"+p+"-") ||
			strings.HasPrefix(bare, p+"_") || strings.HasSuffix(bare, "_"+p) {
			return p, "combo"
		}
	}
	return "", ""
}

func squash(s string) string {
	return strings.NewReplacer("-", "", "_", "", ".", "").Replace(s)
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// osa is the optimal-string-alignment edit distance (Levenshtein + adjacent swaps).
func osa(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	d := make([][]int, len(ra)+1)
	for i := range d {
		d[i] = make([]int, len(rb)+1)
		d[i][0] = i
	}
	for j := 0; j <= len(rb); j++ {
		d[0][j] = j
	}
	for i := 1; i <= len(ra); i++ {
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(ra)][len(rb)]
}
