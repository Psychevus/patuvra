package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type asked struct{ method, path, body, key, agent string }

// host answers in the order given, the last one again and again, and keeps what it was asked.
func host(t *testing.T, answers ...func(http.ResponseWriter)) (*client, *[]asked) {
	t.Helper()
	var got []asked
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		got = append(got, asked{r.Method, r.URL.RequestURI(), string(raw), r.Header.Get("Authorization"), r.Header.Get("User-Agent")})
		answers[min(len(got), len(answers))-1](w)
	}))
	t.Cleanup(s.Close)
	c, err := newClient(s.URL, "pva_test", false)
	if err != nil {
		t.Fatal(err)
	}
	c.wait = func(context.Context, time.Duration) error { return nil }
	return c, &got
}

func says(status int, text string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { w.WriteHeader(status); _, _ = io.WriteString(w, text) }
}

func breaks(w http.ResponseWriter) {
	c, _, _ := w.(http.Hijacker).Hijack()
	_ = c.Close()
}

const (
	good = `{"api":"1.0","mode":"local-commit"}`
	busy = `{"error":"another operation is in progress - retry in a moment"}`
)

func TestAddressAndKey(t *testing.T) {
	for _, x := range []struct {
		address, key string
		http, ok     bool
	}{{"https://bridge.example.org", "k", false, true}, {"https://bridge.example.org/", "k", false, true}, {"http://127.0.0.1:7070", "k", false, true}, {"http://[::1]:7070", "k", false, true},
		{"http://localhost:7070", "k", false, true}, {"http://bridge.example.org", "k", false, false}, {"http://10.0.0.1:7070", "k", false, false}, {"http://10.0.0.1:7070", "k", true, true},
		{"http://127.0.0.1.example.org", "k", false, false}, {"bridge.example.org", "k", false, false}, {"ftp://x", "k", true, false}, {"https://u:p@x", "k", false, false}, {"https://x/api", "k", false, false},
		{"", "k", false, false}, {"https://x", "", false, false}, {"https://x", "k\n", false, false}} {
		if _, err := newClient(x.address, x.key, x.http); (err == nil) != x.ok {
			t.Errorf("%q %q %v: %v", x.address, x.key, x.http, err)
		}
	}
}

func TestAsksWithItsKey(t *testing.T) {
	c, got := host(t, says(200, good))
	s, err := c.server(context.Background())
	if err != nil || s.API != "1.0" || s.Mode != "local-commit" {
		t.Fatal(s, err)
	}
	if g := (*got)[0]; g.method != "GET" || g.path != "/api/v1/server" || g.key != "Bearer pva_test" || !strings.HasPrefix(g.agent, "terraform-provider-") {
		t.Error(g)
	}
}

func TestOneBusyServerAndOneBrokenConnection(t *testing.T) {
	ctx := context.Background()
	c, got := host(t, says(409, busy), says(409, busy), says(200, `{"commit":"c","unit":"u","since":"s","base":"b"}`))
	if a, err := c.apply(ctx, "shop", files{"x", "y"}, "new", nil); err != nil || *a.Commit != "c" || a.Base != "b" || len(*got) != 3 {
		t.Error("a busy server is asked again", err, len(*got))
	}
	if want := `{"app":"shop","base":"new","end":[],"files":{"compose.yaml":"x","paas.toml":"y"}}`; (*got)[0].body != want || (*got)[2].body != want {
		t.Error((*got)[0].body)
	}
	c, got = host(t, breaks, says(200, good))
	if _, err := c.server(ctx); err != nil || len(*got) != 2 {
		t.Error("a question is asked again", err, len(*got))
	}
	c, got = host(t, breaks, says(200, `{}`))
	if _, err := c.apply(ctx, "shop", files{}, "new", nil); err == nil || len(*got) != 1 {
		t.Error("a change whose answer got lost is not sent twice", err, len(*got))
	}
	c, got = host(t, says(409, `{"error":"a migration holds this back","hint":"look first"}`))
	if _, err := c.server(ctx); err == nil || err.Error() != "a migration holds this back\nlook first" || len(*got) != 1 {
		t.Error(err, len(*got))
	}
	c, got = host(t, says(409, busy))
	if _, err := c.server(ctx); err == nil || len(*got) > 60 {
		t.Error("it is not asked for ever", err, len(*got))
	}
}

func TestAnswersThatAreNoneOfTheAPI(t *testing.T) {
	elsewhere, seen := host(t, says(200, good))
	for _, answer := range []func(http.ResponseWriter){says(200, "<html>"), says(502, "<html>"), says(404, ""), func(w http.ResponseWriter) {
		w.Header().Set("Location", elsewhere.base+"/api/v1/server")
		w.WriteHeader(302)
	}} {
		c, _ := host(t, answer)
		if _, err := c.server(context.Background()); err == nil || !strings.Contains(err.Error(), "address of Bridge") {
			t.Error(err)
		}
	}
	if len(*seen) != 0 {
		t.Error("the key went where a redirect pointed")
	}
}

func TestHowADeployEnds(t *testing.T) {
	commit, unit := "c", "u"
	a := applied{Commit: &commit, Unit: &unit, Since: "s"}
	going := says(200, `{"done":false,"stages":[{"label":"Health check passing","state":"active","detail":"2 of 3"}]}`)
	for name, x := range map[string]struct {
		answers []func(http.ResponseWriter)
		says    string
	}{
		"it serves":           {[]func(http.ResponseWriter){going, going, says(200, `{"done":true,"result":"active"}`)}, ""},
		"it failed":           {[]func(http.ResponseWriter){going, says(200, `{"done":true,"result":"failed","why":{"title":"It ended","explanation":"exit 1","actions":["pctl logs shop"]}}`)}, "It ended\nexit 1\n  pctl logs shop"},
		"it failed, no words": {[]func(http.ResponseWriter){says(200, `{"done":true,"result":"blocked","stages":[{"label":"Signature","state":"failed","detail":null}]}`)}, "not deployed: Signature"},
		"a person is asked":   {[]func(http.ResponseWriter){says(200, `{"done":false,"approval":"0123456789abcdef"}`)}, "holds release 0123456789ab."},
		"it takes too long":   {[]func(http.ResponseWriter){going}, "after 1m0s (Health check passing: 2 of 3)"},
	} {
		c, got := host(t, x.answers...)
		err := c.deployed(context.Background(), "shop", "production", a, time.Minute)
		if (err == nil) != (x.says == "") || err != nil && !strings.Contains(err.Error(), x.says) {
			t.Errorf("%s: %v", name, err)
		}
		if p := (*got)[0].path; p != "/api/v1/progress?app=shop&commit=c&env=production&since=s&unit=u" {
			t.Error(p)
		}
	}
	c, got := host(t, going)
	if err := c.deployed(context.Background(), "shop", "production", applied{}, time.Minute); err != nil || len(*got) != 0 {
		t.Error("nothing was committed: nothing to wait for", err)
	}
	c, got = host(t, says(200, `{"base":"old"}`), says(200, `{"base":"old"}`), says(200, `{"base":"b"}`))
	if err := c.read(context.Background(), "shop", applied{Commit: &commit, Base: "b"}); err != nil || len(*got) != 3 {
		t.Error("it waits until the commit is read", err, len(*got))
	}
}

func TestWhatAPlanSays(t *testing.T) {
	texts := func(d diag.Diagnostics) (errors, warnings string) {
		for _, x := range d {
			if x.Severity() == diag.SeverityError {
				errors += x.Summary() + "|" + x.Detail() + "\n"
			} else {
				warnings += x.Summary() + "|" + x.Detail() + "\n"
			}
		}
		return
	}
	parse := func(more string) (r review) {
		if err := json.Unmarshal([]byte(`{"new":true,"base":"new","mode":"local-commit","validation":{"ok":true,"errors":[]},"risks":[]}`), &r); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(more), &r); err != nil {
			t.Fatal(err)
		}
		return
	}
	plan := appModel{Name: types.StringValue("shop"), End: types.BoolValue(false)}
	ends := plan
	ends.End = types.BoolValue(true)
	leaves := `{"new":false,"base":"b","leaves":["qa"],"risks":[{"level":"medium","text":"shop/qa is in Git no more, and goes on running until it is ended"}]}`
	for name, x := range map[string]struct {
		plan             appModel
		review, base     string
		is               bool
		errors, warnings string
	}{
		"a new one":                        {plan, `{}`, "", false, "", ""},
		"a repository elsewhere":           {plan, `{"mode":"pull-request"}`, "", false, "does not change its state repository", ""},
		"it is there already":              {plan, `{"new":false,"base":"b"}`, "", false, "import it with the id shop", ""},
		"a change":                         {plan, `{"new":false,"base":"b"}`, "b", true, "", ""},
		"somebody else changed it":         {plan, `{"new":false,"base":"c"}`, "b", true, "changed by somebody else", ""},
		"files that are refused":           {plan, `{"validation":{"ok":false,"errors":["one","two"]}}`, "", false, "  one\n  two", ""},
		"an environment goes on":           {plan, leaves, "b", true, "", "goes on running"},
		"an environment ends, as was said": {ends, leaves, "b", true, "", "environments end|qa"},
	} {
		errors, warnings := texts(judge(x.plan, parse(x.review), x.is, x.base))
		if (errors == "") != (x.errors == "") || !strings.Contains(errors, x.errors) || (warnings == "") != (x.warnings == "") || !strings.Contains(warnings, x.warnings) {
			t.Errorf("%s: errors %q warnings %q", name, errors, warnings)
		}
	}
	if _, w := texts(judge(ends, parse(leaves), true, "b")); strings.Contains(w, "goes on running") {
		t.Error("it ends, and is said to go on:", w)
	}
}

func TestNames(t *testing.T) {
	for _, x := range []string{"", "Shop", "-a", "a_b", "a/b", "../x", strings.Repeat("a", 64)} {
		if okName.MatchString(x) {
			t.Error(x)
		}
	}
	if !slices.ContainsFunc([]string{"shop"}, okName.MatchString) || !okName.MatchString("a1-b") {
		t.Error("good names")
	}
}
