// Copyright 2026 Maruf Yunus
// SPDX-License-Identifier: Apache-2.0

// Package mcp speaks the Model Context Protocol over stdio and HTTP.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/marufyunus/netquerymcp/internal/tools"
)

// Clients up to 2025-11-25 begin with a handshake. Since 2026-07-28 each
// request stands alone and carries its version. Both kinds are served.
var (
	versions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}
	modern   = "2026-07-28"
)

const (
	metaVersion      = "io.modelcontextprotocol/protocolVersion"
	metaCapabilities = "io.modelcontextprotocol/clientCapabilities"
	metaServer       = "io.modelcontextprotocol/serverInfo"

	badParams       = -32602
	unknownMethod   = -32601
	headerMismatch  = -32020
	unknownRevision = -32022
)

// Server answers MCP messages.
type Server struct {
	Tools   *tools.Set
	Version string
}

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type failure struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type reply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *failure        `json:"error,omitempty"`
}

func (s *Server) about() map[string]any {
	return map[string]any{"name": "netquerymcp", "title": "Net Query MCP", "version": s.Version}
}

// plainHeader reads a header value that may be wrapped in Base64.
func plainHeader(v string) string {
	if in, ok := strings.CutPrefix(v, "=?base64?"); ok {
		if in, ok = strings.CutSuffix(in, "?="); ok {
			if raw, err := base64.StdEncoding.DecodeString(in); err == nil {
				return string(raw)
			}
		}
	}
	return v
}

// standsAlone checks a request of the kind that needs no handshake. It
// returns false for the older kind. header is nil for stdio.
func standsAlone(m message, header http.Header) (bool, *failure) {
	var p struct {
		Name string                     `json:"name"`
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	json.Unmarshal(m.Params, &p)
	raw, ok := p.Meta[metaVersion]
	if !ok {
		if m.Method == "server/discover" || header.Get("Mcp-Protocol-Version") == modern {
			return true, &failure{Code: badParams, Message: "_meta has to carry " + metaVersion + " and " + metaCapabilities}
		}
		return false, nil
	}
	version := ""
	if json.Unmarshal(raw, &version) != nil {
		return true, &failure{Code: badParams, Message: metaVersion + " has to be a text"}
	}
	if _, ok := p.Meta[metaCapabilities]; !ok {
		return true, &failure{Code: badParams, Message: "_meta has to carry " + metaCapabilities}
	}
	if header != nil {
		for _, x := range [][2]string{{"Mcp-Protocol-Version", version}, {"Mcp-Method", m.Method}} {
			if header.Get(x[0]) != x[1] {
				return true, &failure{Code: headerMismatch, Message: "the header " + x[0] + " does not fit the message"}
			}
		}
		if m.Method == "tools/call" && plainHeader(header.Get("Mcp-Name")) != p.Name {
			return true, &failure{Code: headerMismatch, Message: "the header Mcp-Name does not fit the message"}
		}
	}
	if version != modern {
		return true, &failure{Code: unknownRevision, Message: "Unsupported protocol version", Data: map[string]any{"supported": append([]string{modern}, versions...), "requested": version}}
	}
	return true, nil
}

func (s *Server) handle(ctx context.Context, who string, m message, header http.Header) *reply {
	if len(m.ID) == 0 || string(m.ID) == "null" { // a notification
		return nil
	}
	r := &reply{JSONRPC: "2.0", ID: m.ID}
	alone, problem := standsAlone(m, header)
	if problem != nil {
		r.Error = problem
		return r
	}
	capabilities := map[string]any{"tools": map[string]any{}}
	var result map[string]any
	switch m.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(m.Params, &p)
		version := versions[0]
		if slices.Contains(versions, p.ProtocolVersion) {
			version = p.ProtocolVersion
		}
		result = map[string]any{"protocolVersion": version, "capabilities": capabilities, "serverInfo": s.about(), "instructions": s.Tools.Instructions()}
	case "server/discover":
		result = map[string]any{"supportedVersions": append([]string{modern}, versions...), "capabilities": capabilities, "instructions": s.Tools.Instructions()}
	case "ping":
		result = map[string]any{}
	case "tools/list":
		list := []any{}
		for _, t := range s.Tools.List {
			list = append(list, map[string]any{"name": t.Name, "title": t.Title, "description": t.About, "inputSchema": t.Schema(),
				"annotations": map[string]any{"title": t.Title, "readOnlyHint": !t.Writes, "destructiveHint": false, "openWorldHint": true}})
		}
		result = map[string]any{"tools": list}
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(m.Params, &p); err != nil {
			r.Error = &failure{Code: badParams, Message: "arguments have to be an object"}
			return r
		}
		a := s.Tools.Call(ctx, who, p.Name, p.Arguments)
		result = map[string]any{"content": []any{map[string]any{"type": "text", "text": a.Text}}, "isError": a.Failed}
	default:
		r.Error = &failure{Code: unknownMethod, Message: "netquerymcp does not know the method " + m.Method}
		return r
	}
	if alone {
		result["resultType"] = "complete"
		result["_meta"] = map[string]any{metaServer: s.about()}
		if m.Method == "tools/list" || m.Method == "server/discover" { // they only change with the configuration
			result["ttlMs"], result["cacheScope"] = 300000, "private"
		}
	}
	r.Result = result
	return r
}

// answer handles one message or a list of them.
func (s *Server) answer(ctx context.Context, who string, raw []byte, header http.Header) (out []byte, status int) {
	raw = bytes.TrimSpace(raw)
	many := len(raw) > 0 && raw[0] == '['
	var list []message
	var err error
	if many {
		err = json.Unmarshal(raw, &list)
	} else {
		list = make([]message, 1)
		err = json.Unmarshal(raw, &list[0])
	}
	if err != nil || len(list) > 50 {
		return encode(&reply{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &failure{Code: -32700, Message: "this is not a valid message"}}), http.StatusBadRequest
	}
	replies := make([]*reply, len(list))
	var wg sync.WaitGroup
	for i, m := range list {
		wg.Add(1)
		go func() { defer wg.Done(); replies[i] = s.handle(ctx, who, m, header) }()
	}
	wg.Wait()
	replies = slices.DeleteFunc(replies, func(r *reply) bool { return r == nil })
	if len(replies) == 0 {
		return nil, http.StatusAccepted
	}
	if many {
		return encode(replies), http.StatusOK
	}
	status = http.StatusOK
	if e := replies[0].Error; e != nil && header.Get("Mcp-Protocol-Version") >= modern { // the older kind expects 200
		status = http.StatusBadRequest
		if e.Code == unknownMethod {
			status = http.StatusNotFound
		}
	}
	return encode(replies[0]), status
}

func encode(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	return bytes.TrimSpace(b.Bytes())
}

// Stdio serves one client that started this program.
func (s *Server) Stdio(ctx context.Context, in io.Reader, out io.Writer) error {
	lines := bufio.NewReader(in)
	var mu sync.Mutex
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		line, err := lines.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			wg.Add(1)
			work := func() {
				defer wg.Done()
				if a, _ := s.answer(ctx, "stdio", line, nil); a != nil {
					mu.Lock()
					out.Write(append(a, '\n'))
					mu.Unlock()
				}
			}
			if bytes.Contains(line, []byte(`"tools/call"`)) {
				go work() // slow tests must not hold up other questions
			} else {
				work()
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// Handler serves MCP over HTTP at /mcp. check turns a token into the name of
// its owner.
func (s *Server) Handler(check func(token string) (string, bool)) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" { // a web page must not use this server behind the back of a visitor
			if u, err := url.Parse(o); err != nil || u.Host != r.Host {
				http.Error(w, "requests from web pages of other sites are not accepted", http.StatusForbidden)
				return
			}
		}
		kind, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		who, ok := "", false
		if strings.EqualFold(kind, "bearer") {
			who, ok = check(strings.TrimSpace(token))
		}
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="netquerymcp"`)
			http.Error(w, "send a valid token as: Authorization: Bearer <token>", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "only POST is used here", http.StatusMethodNotAllowed)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			http.Error(w, "the message is too long", http.StatusRequestEntityTooLarge)
			return
		}
		a, status := s.answer(r.Context(), who, raw, r.Header)
		if a != nil {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
		}
		w.WriteHeader(status)
		w.Write(a)
	})
	return mux
}
