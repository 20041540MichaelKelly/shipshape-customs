// SPDX-License-Identifier: MIT

package scan

import (
	"reflect"
	"testing"

	"github.com/20041540MichaelKelly/shipshape-customs/internal/ecosystem/npm"
)

func TestTheProjectsOwnNames(t *testing.T) {
	files := map[string]string{
		"web/tsconfig.json": `{
  // short names, with a trailing comma
  "compilerOptions": { "baseUrl": ".", /* and
     a longer comment */ "paths": { "@ui/*": ["./src/ui/*"], "config": ["./config.ts"], "*": ["./types/*"], } },
}`,
		"lib/deno.json":      `{"name":"@shop/lib","imports":{"@std/fs":"jsr:@std/fs@1","far":"https://x.io/far.ts","lodash":"npm:lodash@4"}}`,
		"app/vite.config.ts": "export default defineConfig({\n  resolve: {\n    alias: {\n      '@parts': path.resolve(__dirname, './src/parts'), // ours\n      store: './src/store',\n    },\n  },\n  server: { port: 3000 },\n});\n",
		"b/vite.config.js":   "export default { resolve: { alias: [{ find: '@things', replacement: '/src/things' }] } }\n",
		"package.json":       `{"name":"shop","imports":{"left":"./x.js"}}`,
		"tsconfig.bad.json":  `{ nonsense`,
	}
	var list []string
	for f := range files {
		list = append(list, f)
	}
	own := shortNames(list, func(f string) ([]byte, error) { return []byte(files[f]), nil })
	if want := map[string]bool{"@ui/": true, "config": true, "@shop/lib": true, "@std/fs": true, "far": true, "@parts": true, "@parts/": true, "store": true, "store/": true, "@things": true, "@things/": true}; !reflect.DeepEqual(own, want) {
		t.Errorf("got %v", own)
	}
	src := "import a from '@ui/button';\nimport b from '@ui-kit/button';\nimport c from 'config';\nimport d from 'config-lite';\nimport e from '@shop/lib/x';\nimport f from '@std/fs';\nimport g from 'lodash';\nimport h from '@parts/a/b';\nimport i from 'store';\n"
	var got []string
	for _, i := range (npm.Adapter{}).ParseImports("web/a.ts", []byte(src), own) {
		got = append(got, i.Module)
	}
	if want := []string{"@ui-kit/button", "config-lite", "lodash"}; !reflect.DeepEqual(got, want) {
		t.Errorf("still to look up: %v, want %v", got, want)
	}
}
