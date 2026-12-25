package impl

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"Pantegnos/internal/modules"

	"github.com/vmihailenco/msgpack/v5"
	"github.com/vmihailenco/msgpack/v5/msgpcode"
)

const (
	rocketExtension   = ".rkt"
	rocketMaxInflated = 4 << 20
	rocketExtUint8    = 0x10
	rocketExtUint16   = 0x11
)

var (
	rocketLinkDomains = []string{"rockettunnel.app", "rcktnl.online", "rcktnl.site"}
	rocketKeys        = map[int][8]byte{
		1: {58, 127, 178, 217, 76, 133, 225, 98},
		2: {44, 4, 212, 235, 18, 85, 174, 32},
	}
)

type rocketUint8 uint8

type rocketUint16 uint16

type rocketLink struct {
	kind string
	data string
}

type rocketConfig struct {
	Type        string           `json:"type,omitempty"`
	Name        string           `json:"name,omitempty"`
	Hostname    string           `json:"hostname,omitempty"`
	Port        any              `json:"port,omitempty"`
	Username    string           `json:"username,omitempty"`
	Auth        string           `json:"auth,omitempty"`
	DgramL5     any              `json:"dgraml5,omitempty"`
	TLS         map[string]any   `json:"tls,omitempty"`
	Params      any              `json:"params,omitempty"`
	AuthMethod  string           `json:"auth_method,omitempty"`
	HTTP        any              `json:"http,omitempty"`
	Iface       any              `json:"iface,omitempty"`
	Peers       any              `json:"peers,omitempty"`
	V           any              `json:"v,omitempty"`
	Hosts       []map[string]any `json:"hosts,omitempty"`
	Password    string           `json:"password,omitempty"`
	Path        string           `json:"path,omitempty"`
	Fallback    map[string]any   `json:"fallback,omitempty"`
	Exportable  *bool            `json:"exportable,omitempty"`
	Vless       map[string]any   `json:"vless,omitempty"`
	Shadowsocks map[string]any   `json:"shadowsocks,omitempty"`
}

func init() {
	msgpack.RegisterExtDecoder(rocketExtUint8, rocketUint8(0), rocketExtDecoder(1))
	msgpack.RegisterExtDecoder(rocketExtUint16, rocketUint16(0), rocketExtDecoder(2))

	modules.Register(modules.Module{
		Name:      "RocketTunnel",
		ApkAuthor: "https://play.google.com/store/apps/details?id=com.hypertunnel.android",
		Proto:     []string{"rockettunnel"},
		Extension: rocketExtension,
		Match:     rocketMatch,
		Decrypt:   decryptRocketTunnel,
	})
}

func rocketExtDecoder(want int) func(*msgpack.Decoder, reflect.Value, int) error {
	return func(d *msgpack.Decoder, v reflect.Value, extLen int) error {
		buf := make([]byte, extLen)
		if err := d.ReadFull(buf); err != nil {
			return err
		}
		raw := buf
		expanded := false
		if extLen == 1 && buf[0] == 0 {
			if code, err := d.PeekCode(); err == nil && msgpcode.IsBin(code) {
				val, err := d.DecodeInterface()
				if err != nil {
					return err
				}
				switch b := val.(type) {
				case []byte:
					raw = b
				case string:
					raw = []byte(b)
				default:
					return fmt.Errorf("expanded ext payload is %T, want bytes", val)
				}
				expanded = true
			}
		}
		if (!expanded && len(raw) != want) || (expanded && (len(raw) == 0 || len(raw) > want)) {
			return fmt.Errorf("ext value is %d bytes, want %d", len(raw), want)
		}
		var n uint64
		for _, b := range raw {
			n = n<<8 | uint64(b)
		}
		v.SetUint(n)
		return nil
	}
}

func rocketMatch(content []byte) bool {
	_, err := rocketParseLink(string(content))
	return err == nil
}

func rocketDomain(host string) bool {
	return slices.Contains(rocketLinkDomains, host)
}

func rocketSplitNonEmpty(value, sep string) []string {
	parts := strings.Split(value, sep)
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func rocketParseLink(text string) (rocketLink, error) {
	trimmed := strings.TrimSpace(text)
	idx := strings.Index(trimmed, "://")
	if idx <= 0 {
		return rocketLink{}, fmt.Errorf("not a RocketTunnel link")
	}
	scheme := strings.ToLower(trimmed[:idx])
	rest := trimmed[idx+3:]
	var kind, data string
	switch scheme {
	case "http", "https":
		parts := rocketSplitNonEmpty(rest, "/")
		if len(parts) < 3 {
			return rocketLink{}, fmt.Errorf("link path is too short")
		}
		host := strings.ToLower(parts[0])
		if !rocketDomain(host) {
			return rocketLink{}, fmt.Errorf("unsupported link domain %q", host)
		}
		kind = strings.ToLower(parts[1])
		data = strings.Join(parts[2:], "/")
	case "rockettunnel":
		parts := strings.Split(rest, "/")
		if len(parts) >= 2 && (strings.EqualFold(parts[0], "i") || strings.EqualFold(parts[0], "c")) {
			kind = strings.ToLower(parts[0])
			data = strings.Join(parts[1:], "/")
		} else {
			kind = "c"
			data = rest
		}
	default:
		return rocketLink{}, fmt.Errorf("unsupported scheme %q", scheme)
	}
	if question := strings.IndexByte(data, '?'); question >= 0 {
		data = data[:question]
	}
	if kind != "i" && kind != "c" {
		return rocketLink{}, fmt.Errorf("unsupported link type %q", kind)
	}
	decoded, err := url.PathUnescape(data)
	if err != nil {
		return rocketLink{}, fmt.Errorf("link payload escaping: %w", err)
	}
	return rocketLink{kind: kind, data: decoded}, nil
}

func rocketBase64(value string) ([]byte, error) {
	clean := strings.TrimSpace(value)
	if decoded, err := base64.StdEncoding.DecodeString(clean); err == nil {
		return decoded, nil
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(clean, "=")); err == nil {
		return decoded, nil
	}
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(clean, "="))
}

func rocketRequestText(req modules.Request) string {
	text := strings.TrimSpace(string(req.Data))
	if text != "" {
		return text
	}
	if req.Proto != "" {
		return req.Proto + "://" + req.Payload
	}
	return req.Payload
}

func rocketXor(body []byte, seed byte, version int) ([]byte, error) {
	base, ok := rocketKeys[version]
	if !ok {
		return nil, fmt.Errorf("unsupported AstroConfig wire version %d", version)
	}
	for i := range body {
		slide := i % len(base)
		key := base[slide] ^ (seed << uint(slide))
		body[i] ^= key
	}
	return body, nil
}

func rocketInflate(body []byte) ([]byte, error) {
	zr, err := zlib.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("payload is not a zlib stream: %w", err)
	}
	defer zr.Close()
	out, err := io.ReadAll(io.LimitReader(zr, rocketMaxInflated+1))
	if err != nil {
		return nil, fmt.Errorf("inflate failed: %w", err)
	}
	if len(out) > rocketMaxInflated {
		return nil, fmt.Errorf("inflated payload exceeds the %d byte limit", rocketMaxInflated)
	}
	return out, nil
}

func rocketInt(v any) (int64, bool) {
	switch x := v.(type) {
	case rocketUint8:
		return int64(x), true
	case rocketUint16:
		return int64(x), true
	case int:
		return int64(x), true
	case int8:
		return int64(x), true
	case int16:
		return int64(x), true
	case int32:
		return int64(x), true
	case int64:
		return x, true
	case uint:
		return int64(x), true
	case uint8:
		return int64(x), true
	case uint16:
		return int64(x), true
	case uint32:
		return int64(x), true
	case uint64:
		return int64(x), true
	case float32:
		return int64(x), true
	case float64:
		return int64(x), true
	}
	return 0, false
}

func rocketString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if n, ok := rocketInt(v); ok {
		return strconv.FormatInt(n, 10)
	}
	return ""
}

func rocketPlain(v any) any {
	switch x := v.(type) {
	case rocketUint8:
		return int64(x)
	case rocketUint16:
		return int64(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for key, value := range x {
			out[key] = rocketPlain(value)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, value := range x {
			out[i] = rocketPlain(value)
		}
		return out
	default:
		return v
	}
}

func rocketLookup(m map[string]any, idx int) (any, bool) {
	v, ok := m[strconv.Itoa(idx)]
	return v, ok
}

func rocketNumber(v any) any {
	if n, ok := rocketInt(v); ok {
		return n
	}
	return rocketPlain(v)
}

func rocketDgramL5(v any) any {
	if m, ok := v.(map[string]any); ok {
		port := m["port"]
		if port != nil {
			m = map[string]any{"hostname": m["hostname"], "port": rocketNumber(port)}
		}
		return rocketPlain(m)
	}
	if n, ok := rocketInt(v); ok {
		return map[string]any{"hostname": "127.0.0.1", "port": n}
	}
	return rocketPlain(v)
}

func rocketTLS(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := map[string]any{}
	if sni, ok := m["0"]; ok && sni != nil {
		out["sni"] = rocketPlain(sni)
	}
	if alpn, ok := m["1"]; ok && alpn != nil {
		out["alpn"] = rocketPlain(alpn)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func rocketHosts(v any) []map[string]any {
	items, ok := v.([]any)
	if !ok {
		return nil
	}
	hosts := make([]map[string]any, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		host := map[string]any{}
		if raw, ok := m["0"]; ok && raw != nil {
			host["host"] = rocketPlain(raw)
		}
		for key, name := range map[string]string{"1": "port", "2": "flag", "3": "delay"} {
			if raw, ok := m[key]; ok && raw != nil {
				host[name] = rocketNumber(raw)
			}
		}
		if raw, ok := m["4"]; ok && raw != nil {
			host["server_name"] = rocketPlain(raw)
		}
		if raw, ok := m["5"]; ok && raw != nil {
			host["sni"] = rocketPlain(raw)
		}
		hosts = append(hosts, host)
	}
	return hosts
}

func rocketFallback(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := map[string]any{}
	if raw, ok := m["0"]; ok && raw != nil {
		out["host"] = rocketPlain(raw)
	}
	if raw, ok := m["1"]; ok && raw != nil {
		out["port"] = rocketNumber(raw)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func rocketVless(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := map[string]any{}
	if raw, ok := m["0"]; ok && raw != nil {
		out["uuid"] = rocketPlain(raw)
	}
	if raw, ok := m["1"]; ok && raw != nil {
		out["hostname"] = rocketPlain(raw)
	}
	if raw, ok := m["2"]; ok && raw != nil {
		out["port"] = rocketNumber(raw)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func rocketShadowsocks(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	raw, ok := m["0"]
	if !ok || raw == nil {
		return nil
	}
	return map[string]any{"method": rocketPlain(raw)}
}

func rocketNormalize(m map[string]any) rocketConfig {
	var cfg rocketConfig
	if v, ok := rocketLookup(m, 0); ok {
		cfg.Type = rocketString(v)
	}
	if v, ok := rocketLookup(m, 1); ok {
		cfg.Name = rocketString(v)
	}
	if v, ok := rocketLookup(m, 2); ok {
		cfg.Hostname = rocketString(v)
	}
	if v, ok := rocketLookup(m, 3); ok && v != nil {
		cfg.Port = rocketNumber(v)
	}
	if v, ok := rocketLookup(m, 4); ok {
		cfg.Username = rocketString(v)
	}
	if v, ok := rocketLookup(m, 5); ok {
		cfg.Auth = rocketString(v)
	}
	if v, ok := rocketLookup(m, 6); ok && v != nil {
		cfg.DgramL5 = rocketDgramL5(v)
	}
	if v, ok := rocketLookup(m, 7); ok && v != nil {
		cfg.TLS = rocketTLS(v)
	}
	if v, ok := rocketLookup(m, 8); ok {
		cfg.Params = rocketPlain(v)
	}
	if v, ok := rocketLookup(m, 9); ok {
		cfg.AuthMethod = rocketString(v)
	}
	if v, ok := rocketLookup(m, 10); ok {
		cfg.HTTP = rocketPlain(v)
	}
	if v, ok := rocketLookup(m, 11); ok {
		cfg.Iface = rocketPlain(v)
	}
	if v, ok := rocketLookup(m, 12); ok {
		cfg.Peers = rocketPlain(v)
	}
	if v, ok := rocketLookup(m, 13); ok {
		cfg.V = rocketPlain(v)
	}
	if v, ok := rocketLookup(m, 14); ok && v != nil {
		cfg.Hosts = rocketHosts(v)
	}
	if v, ok := rocketLookup(m, 15); ok {
		cfg.Password = rocketString(v)
	}
	if v, ok := rocketLookup(m, 16); ok {
		cfg.Path = rocketString(v)
	}
	if v, ok := rocketLookup(m, 17); ok && v != nil {
		cfg.Fallback = rocketFallback(v)
	}
	if v, ok := rocketLookup(m, 18); ok {
		if flag, ok := v.(bool); ok {
			cfg.Exportable = &flag
		}
	}
	if v, ok := rocketLookup(m, 19); ok && v != nil {
		cfg.Vless = rocketVless(v)
	}
	if v, ok := rocketLookup(m, 20); ok && v != nil {
		cfg.Shadowsocks = rocketShadowsocks(v)
	}
	return cfg
}

func rocketDecodeAstro(payload string) (int, bool, bool, byte, []rocketConfig, error) {
	raw, err := rocketBase64(payload)
	if err != nil {
		return 0, false, false, 0, nil, fmt.Errorf("payload base64: %w", err)
	}
	if len(raw) < 2 {
		return 0, false, false, 0, nil, fmt.Errorf("buffer too short (need at least 2 header bytes)")
	}
	header := raw[0]
	version := int((header >> 2) & 0x3f)
	locked := header&0x02 != 0
	compressed := header&0x01 != 0
	seed := raw[1]
	if _, ok := rocketKeys[version]; !ok {
		return version, locked, compressed, seed, nil, fmt.Errorf("unsupported AstroConfig wire version %d", version)
	}
	body := raw[2:]
	if locked {
		if body, err = rocketXor(body, seed, version); err != nil {
			return version, locked, compressed, seed, nil, err
		}
	}
	if compressed {
		if body, err = rocketInflate(body); err != nil {
			return version, locked, compressed, seed, nil, err
		}
	}
	var root any
	if err := msgpack.Unmarshal(body, &root); err != nil {
		return version, locked, compressed, seed, nil, fmt.Errorf("MessagePack: %w", err)
	}
	items, ok := root.([]any)
	if !ok {
		return version, locked, compressed, seed, nil, fmt.Errorf("MessagePack root must be an array of configs")
	}
	configs := make([]rocketConfig, 0, len(items))
	for i, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return version, locked, compressed, seed, nil, fmt.Errorf("config %d is not a MessagePack map", i+1)
		}
		configs = append(configs, rocketNormalize(m))
	}
	return version, locked, compressed, seed, configs, nil
}

func rocketOneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) > 80 {
		return string(runes[:77]) + "..."
	}
	return s
}

func rocketSummary(kind, name, hostname string, port any, authMethod string, exportable *bool) string {
	var parts []string
	if kind == "" {
		kind = "unknown"
	}
	parts = append(parts, kind)
	if name != "" {
		parts = append(parts, fmt.Sprintf("%q", rocketOneLine(name)))
	}
	if hostname != "" {
		target := hostname
		if n, ok := rocketInt(port); ok {
			target += ":" + strconv.FormatInt(n, 10)
		}
		parts = append(parts, "at "+target)
	}
	if authMethod != "" {
		parts = append(parts, "("+authMethod+")")
	}
	if exportable != nil && !*exportable {
		parts = append(parts, "[no re-export]")
	}
	return strings.Join(parts, " ")
}

func rocketConfigSummary(cfg rocketConfig) string {
	return rocketSummary(cfg.Type, cfg.Name, cfg.Hostname, cfg.Port, cfg.AuthMethod, cfg.Exportable)
}

func rocketLegacySummary(item any) string {
	m, ok := item.(map[string]any)
	if !ok {
		return "unknown"
	}
	var exportable *bool
	if flag, ok := m["exportable"].(bool); ok {
		exportable = &flag
	}
	return rocketSummary(
		rocketString(m["type"]),
		rocketString(m["name"]),
		rocketString(m["hostname"]),
		m["port"],
		rocketString(m["auth_method"]),
		exportable,
	)
}

func rocketIndentJSON(v any) (string, error) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func rocketOutputName(fileName string) string {
	if strings.EqualFold(filepath.Ext(fileName), ".txt") {
		return fileName
	}
	return modules.OutputName(fileName, rocketExtension)
}

func decryptRocketTunnel(req modules.Request) (modules.Result, error) {
	link, err := rocketParseLink(rocketRequestText(req))
	if err != nil {
		return modules.Result{}, fmt.Errorf("rockettunnel: %w", err)
	}

	var sb strings.Builder
	sb.WriteString("// ---- RocketTunnel profile ----\n")

	switch link.kind {
	case "c":
		raw, err := rocketBase64(link.data)
		if err != nil {
			return modules.Result{}, fmt.Errorf("rockettunnel: legacy payload base64: %w", err)
		}
		var parsed any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return modules.Result{}, fmt.Errorf("rockettunnel: legacy payload JSON: %w", err)
		}
		configs := rocketLegacyConfigs(parsed)
		sb.WriteString("// link type: legacy JSON (c)\n")
		sb.WriteString("// locked: no\n")
		fmt.Fprintf(&sb, "// configs: %d\n", len(configs))
		for i, item := range configs {
			fmt.Fprintf(&sb, "// config %d: %s\n", i+1, rocketLegacySummary(item))
		}
		var out bytes.Buffer
		if err := json.Indent(&out, raw, "", "  "); err != nil {
			sb.WriteString("\n")
			sb.WriteString(string(raw))
		} else {
			sb.WriteString("\n")
			sb.Write(out.Bytes())
		}
		if !strings.HasSuffix(sb.String(), "\n") {
			sb.WriteString("\n")
		}
		return modules.Result{
			Text:     sb.String(),
			FileName: rocketOutputName(req.FileName),
			Echo:     true,
		}, nil

	case "i":
		version, locked, compressed, seed, configs, err := rocketDecodeAstro(link.data)
		if err != nil {
			return modules.Result{}, fmt.Errorf("rockettunnel: %w", err)
		}
		fmt.Fprintf(&sb, "// wire version: %d\n", version)
		if locked {
			fmt.Fprintf(&sb, "// locked: yes (static-key XOR obfuscation, seed 0x%02x)\n", seed)
		} else {
			sb.WriteString("// locked: no\n")
		}
		if compressed {
			sb.WriteString("// compressed: yes (zlib)\n")
		} else {
			sb.WriteString("// compressed: no\n")
		}
		fmt.Fprintf(&sb, "// configs: %d\n", len(configs))
		for i, cfg := range configs {
			fmt.Fprintf(&sb, "// config %d: %s\n", i+1, rocketConfigSummary(cfg))
		}
		rendered, err := rocketIndentJSON(configs)
		if err != nil {
			return modules.Result{}, fmt.Errorf("rockettunnel: render configs: %w", err)
		}
		sb.WriteString("\n")
		sb.WriteString(rendered)
		sb.WriteString("\n")
		return modules.Result{
			Text:     sb.String(),
			FileName: rocketOutputName(req.FileName),
			Echo:     true,
		}, nil
	}

	return modules.Result{}, fmt.Errorf("rockettunnel: unsupported link type %q", link.kind)
}

func rocketLegacyConfigs(parsed any) []any {
	if obj, ok := parsed.(map[string]any); ok {
		if raw, ok := obj["configs"]; ok {
			if arr, ok := raw.([]any); ok {
				return arr
			}
		}
		return []any{obj}
	}
	return []any{parsed}
}
