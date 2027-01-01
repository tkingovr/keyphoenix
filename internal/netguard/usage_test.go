package netguard

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Names that reach the network without this package's checks. Everything else
// in these packages, such as serving requests or parsing addresses, is fine.
var unguarded = map[string][]string{
	"net/http": {"Client", "Transport", "DefaultClient", "DefaultTransport", "Get", "Head", "Post", "PostForm"},
	"net": {"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "DialUnix", "Dialer",
		"ListenPacket", "ListenUDP", "ListenIP", "ListenMulticastUDP"},
	"crypto/tls":        {"Dial", "DialWithDialer", "Dialer"},
	"net/smtp":          {"Dial", "SendMail"},
	"net/rpc":           {"Dial", "DialHTTP", "DialHTTPPath"},
	"net/http/httputil": {"ReverseProxy", "NewSingleHostReverseProxy"},
}

// The only exceptions, as file and function. "" stands for the whole file.
var exceptions = map[string]string{
	"cmd/keyphoenix/main.go":                                 "healthcheck", // asks this machine's own server
	"internal/connector/entra/entrasim/entrasim.go":          "",            // answers in memory; only tests may import it
	"internal/connector/okta/oktasim/oktasim.go":             "",            // the same
	"internal/connector/keyvault/keyvaultsim/keyvaultsim.go": "",            // the same
}

// testOnly packages may not be imported by code that ships.
var testOnly = []string{"/internal/connector/entra/entrasim", "/internal/connector/okta/oktasim", "/internal/connector/keyvault/keyvaultsim", "/internal/connector/connectortest", "/internal/store/storetest"}

// unguardedUses lists the uses of an unguarded client in one file. A pointer
// type such as *http.Client is allowed, because it only passes a client on.
func unguardedUses(fset *token.FileSet, name string, f *ast.File) (found []string) {
	report := func(pos token.Pos, what string) {
		found = append(found, fmt.Sprintf("%s:%d: %s", name, fset.Position(pos).Line, what))
	}
	imports := map[string]string{} // the name used in this file, to the package
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		for _, t := range testOnly {
			if strings.HasSuffix(p, t) && !slices.ContainsFunc(testOnly, func(t string) bool { return strings.HasPrefix("/"+name, t+"/") }) {
				report(im.Pos(), "imports the test package "+p)
			}
		}
		if unguarded[p] == nil {
			continue
		}
		local := path.Base(p)
		if im.Name != nil {
			local = im.Name.Name
		}
		if local == "." {
			report(im.Pos(), "imports "+p+" without a name")
		}
		imports[local] = p
	}
	allowed, excepted := exceptions[name]
	for _, decl := range f.Decls {
		if fn, ok := decl.(*ast.FuncDecl); excepted && (allowed == "" || ok && fn.Recv == nil && fn.Name.Name == allowed) {
			continue
		}
		pointers := map[ast.Expr]bool{}
		ast.Inspect(decl, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.StarExpr:
				pointers[n.X] = true
			case *ast.SelectorExpr:
				x, ok := n.X.(*ast.Ident)
				if ok && !pointers[n] && slices.Contains(unguarded[imports[x.Name]], n.Sel.Name) {
					report(n.Pos(), imports[x.Name]+"."+n.Sel.Name)
				}
			}
			return true
		})
	}
	return found
}

// Code that ships reaches other systems only through Client. This is what
// makes the address checks hold for code that is yet to be written.
func TestNoOtherClient(t *testing.T) {
	root := filepath.Join("..", "..")
	files := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, _ := filepath.Rel(root, p)
		name = filepath.ToSlash(name)
		if d.IsDir() {
			if name == "web/node_modules" || name == ".git" || name == "internal/netguard" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		files++
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		for _, use := range unguardedUses(fset, name, f) {
			t.Errorf("%s: use internal/netguard to reach other systems", use)
		}
		return nil
	})
	if err != nil || files < 20 {
		t.Fatalf("read %d files: %v", files, err)
	}
	for name := range exceptions {
		if _, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, name), nil, 0); err != nil {
			t.Errorf("remove the exception for a file that is gone: %v", err)
		}
	}
}

func TestUnguardedUses(t *testing.T) {
	const main = "cmd/keyphoenix/main.go"
	for _, tc := range []struct {
		name, file, code string
		want             int
	}{
		{"client value", "x.go", `import "net/http"; var c = &http.Client{}`, 1},
		{"new client", "x.go", `import "net/http"; var c = new(http.Client)`, 1},
		{"zero client", "x.go", `import "net/http"; type s struct{ c http.Client }`, 1},
		{"default client", "x.go", `import "net/http"; func f() { http.DefaultClient.Do(nil); http.Get("") }`, 2},
		{"another name", "x.go", `import web "net/http"; func f() { web.Post("", "", nil) }`, 1},
		{"no name", "x.go", `import . "net/http"; func f() { Get("") }`, 1},
		{"raw connection", "x.go", `import ("net"; "crypto/tls"); func f() { net.Dial("", ""); tls.Dial("", "", nil) }`, 2},
		{"mail", "x.go", `import "net/smtp"; func f() { smtp.SendMail("", nil, "", nil, nil) }`, 1},
		{"simulator in shipped code", "x.go", `import _ "github.com/tkingovr/keyphoenix/internal/connector/entra/entrasim"`, 1},
		{"client passed on", "x.go", `import "net/http"; func f(c *http.Client) *http.Client { return c }`, 0},
		{"server", "x.go", `import "net/http"; func f(w http.ResponseWriter, r *http.Request) { http.Error(w, "", 500) }`, 0},
		{"health check", main, `import "net/http"; func healthcheck() { http.DefaultClient.Do(nil) }`, 0},
		{"beside the health check", main, `import "net/http"; func serve() { http.DefaultClient.Do(nil) }`, 1},
	} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, tc.file, "package x; "+tc.code, 0)
		if err != nil {
			t.Fatal(tc.name, err)
		}
		if got := unguardedUses(fset, tc.file, f); len(got) != tc.want {
			t.Errorf("%s: found %v, want %d", tc.name, got, tc.want)
		}
	}
}
