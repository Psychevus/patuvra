package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	apiBase   = "/api/v1"
	newApp    = "new"           // the base of an app that is not there
	mostBytes = 8 << 20         // of an answer
	busyFor   = 5 * time.Minute // while another change is being made
)

// client asks one server. Its key goes into one header and nowhere else.
type client struct {
	base string
	key  string
	http *http.Client
	wait func(context.Context, time.Duration) error // between two tries; a test does not sleep
}

// apiError is what the server answered instead of 200.
type apiError struct {
	Status  int
	Message string `json:"error"`
	Hint    string `json:"hint"`
}

func (e *apiError) Error() string {
	text := e.Message
	if text == "" {
		text = fmt.Sprintf("the server answered %d", e.Status)
	}
	if e.Hint != "" {
		text += "\n" + e.Hint
	}
	return text
}

func pause(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func newClient(address, key string, allowHTTP bool) (*client, error) {
	u, err := url.Parse(strings.TrimRight(address, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.Path != "" || u.User != nil || u.RawQuery != "" {
		return nil, fmt.Errorf("%q is no address of a server, such as https://bridge.example.org", address)
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme == "http" && u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) && !allowHTTP {
		return nil, fmt.Errorf("%s would carry the key without encryption: use https, or allow_http = true inside a VPN", address)
	}
	if strings.TrimSpace(key) != key || key == "" {
		return nil, errors.New("the key is empty or has white space around it")
	}
	return &client{base: u.String(), key: key, wait: pause, http: &http.Client{
		Timeout: 15 * time.Minute,
		// the key is for this address: a redirect to another one is an answer, not a place to go
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// call asks once more while the server is busy with another change, and for a GET also when the connection broke: a change is sent once.
func (c *client) call(ctx context.Context, method, path string, query url.Values, body, out any) error {
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
	}
	for waited, step := time.Duration(0), time.Second; ; step = min(step*2, 15*time.Second) {
		err := c.once(ctx, method, path, query, raw, out)
		var said *apiError
		busy := errors.As(err, &said) && said.Status == http.StatusConflict && strings.Contains(said.Message, "another operation is in progress")
		broken := err != nil && said == nil && method == http.MethodGet && ctx.Err() == nil
		if !busy && !broken || waited >= busyFor || broken && waited >= time.Minute {
			return err
		}
		if err := c.wait(ctx, step); err != nil {
			return err
		}
		waited += step
	}
}

func (c *client) once(ctx context.Context, method, path string, query url.Values, raw []byte, out any) error {
	at := c.base + apiBase + path
	if len(query) > 0 {
		at += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, at, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "terraform-provider-"+typeName+"/"+version)
	if raw != nil && method != http.MethodGet {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	text, err := io.ReadAll(io.LimitReader(res.Body, mostBytes))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		said := &apiError{Status: res.StatusCode}
		if json.Unmarshal(text, said) != nil || said.Message == "" {
			said.Message = fmt.Sprintf("%s %s answered %d, and not as the API does: is this the address of Bridge?", method, at, res.StatusCode)
		}
		return said
	}
	if err := json.Unmarshal(text, out); err != nil {
		return &apiError{Status: res.StatusCode, Message: fmt.Sprintf("%s %s did not answer with JSON: is this the address of Bridge?", method, at)}
	}
	return nil
}

// ---------------------------------------------------------------------------------------------- what the API says (docs/openapi.json)

type files struct {
	Compose string `json:"compose.yaml"`
	Paas    string `json:"paas.toml"`
}

type server struct {
	API      string `json:"api"`
	Product  string `json:"product"`
	Version  string `json:"version"`
	Instance string `json:"instance"`
	Domain   string `json:"domain"`
	Mode     string `json:"mode"`
}

type app struct {
	Exists bool   `json:"exists"`
	Files  files  `json:"files"`
	Base   string `json:"base"`
	Mode   string `json:"mode"`
}

type review struct {
	New          bool     `json:"new"`
	Base         string   `json:"base"`
	Nothing      bool     `json:"nothing"`
	Leaves       []string `json:"leaves"`
	Mode         string   `json:"mode"`
	Environments map[string]struct {
		Release   string `json:"release"`
		Redeploys bool   `json:"redeploys"`
		Enabled   *bool  `json:"enabled"`
	} `json:"environments"`
	Validation struct {
		OK     bool     `json:"ok"`
		Errors []string `json:"errors"`
	} `json:"validation"`
	Risks []struct {
		Level string `json:"level"`
		Text  string `json:"text"`
	} `json:"risks"`
}

type applied struct {
	Commit *string `json:"commit"`
	Unit   *string `json:"unit"`
	Since  string  `json:"since"`
	Base   string  `json:"base"`
}

type progress struct {
	Done     bool    `json:"done"`
	Result   *string `json:"result"`
	Approval *string `json:"approval"`
	Stages   []struct {
		Label  string  `json:"label"`
		State  string  `json:"state"`
		Detail *string `json:"detail"`
	} `json:"stages"`
	Why *struct {
		Title       string   `json:"title"`
		Explanation string   `json:"explanation"`
		Actions     []string `json:"actions"`
	} `json:"why"`
}

type environment struct {
	App        string   `json:"app"`
	Env        string   `json:"env"`
	Release    string   `json:"release"`
	Health     string   `json:"health"`
	Hosts      []string `json:"hosts"`
	Containers int64    `json:"containers"`
}

func (c *client) server(ctx context.Context) (out server, err error) {
	return out, c.call(ctx, http.MethodGet, "/server", nil, nil, &out)
}

func (c *client) app(ctx context.Context, name string) (out app, err error) {
	return out, c.call(ctx, http.MethodGet, "/app", url.Values{"app": {name}}, nil, &out)
}

func (c *client) review(ctx context.Context, name string, f files) (out review, err error) {
	return out, c.call(ctx, http.MethodPost, "/app/review", nil, map[string]any{"app": name, "files": f}, &out)
}

func (c *client) apply(ctx context.Context, name string, f files, base string, end []string) (out applied, err error) {
	if end == nil {
		end = []string{}
	}
	return out, c.call(ctx, http.MethodPost, "/app/apply", nil, map[string]any{"app": name, "files": f, "base": base, "end": end}, &out)
}

func (c *client) remove(ctx context.Context, name string) error {
	var out struct{}
	return c.call(ctx, http.MethodPost, "/app/remove", nil, map[string]any{"app": name, "confirm": name}, &out)
}

func (c *client) environments(ctx context.Context) ([]environment, error) {
	var out struct {
		Environments []environment `json:"environments"`
	}
	err := c.call(ctx, http.MethodGet, "/environments", nil, nil, &out)
	return out.Environments, err
}

// read waits until the server has read the commit that it made: before that it still answers with the files of the commit before, which a plan would take for
// somebody's change.
func (c *client) read(ctx context.Context, name string, a applied) error {
	for waited := time.Duration(0); a.Commit != nil && waited < 3*time.Minute; waited += 2 * time.Second {
		is, err := c.app(ctx, name)
		if err != nil {
			return err
		}
		if is.Base == a.Base {
			break
		}
		if err := c.wait(ctx, 2*time.Second); err != nil {
			return err
		}
	}
	return nil
}

// deployed waits until that commit serves in that environment, or says why it does not.
func (c *client) deployed(ctx context.Context, name, env string, a applied, most time.Duration) error {
	if a.Commit == nil || a.Unit == nil {
		return nil
	}
	query, last := url.Values{"app": {name}, "env": {env}, "commit": {*a.Commit}, "unit": {*a.Unit}, "since": {a.Since}}, "nothing yet"
	for waited := time.Duration(0); ; waited += 3 * time.Second {
		var p progress
		if err := c.call(ctx, http.MethodGet, "/progress", query, nil, &p); err != nil {
			return err
		}
		switch {
		case p.Done && p.Result != nil && *p.Result == "active":
			return nil
		case p.Done:
			text := name + "/" + env + " was not deployed"
			if p.Why != nil {
				text += ": " + p.Why.Title + "\n" + p.Why.Explanation
				for _, a := range p.Why.Actions {
					text += "\n  " + a
				}
			} else {
				text += ": " + stages(p, "failed")
			}
			return errors.New(text)
		case p.Approval != nil:
			return fmt.Errorf("%s/%s waits for a person: the risk gate holds release %.12s. Approve it in Bridge, or with POST %s/approve", name, env, *p.Approval, apiBase)
		}
		if now := stages(p, "active"); now != "" {
			last = now
		}
		if waited >= most {
			return fmt.Errorf("%s/%s does not serve this commit after %s (%s). It goes on by itself; wait_minutes says how long to wait here", name, env, most, last)
		}
		if err := c.wait(ctx, 3*time.Second); err != nil {
			return err
		}
	}
}

func stages(p progress, state string) string {
	var out []string
	for _, s := range p.Stages {
		if s.State == state {
			text := s.Label
			if s.Detail != nil && *s.Detail != "" {
				text += ": " + *s.Detail
			}
			out = append(out, text)
		}
	}
	return strings.Join(out, "; ")
}
