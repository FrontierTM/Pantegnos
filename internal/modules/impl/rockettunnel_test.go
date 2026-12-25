package impl

import (
	"encoding/base64"
	"strings"
	"testing"

	"Pantegnos/internal/modules"
)

const (
	rocketSampleLink   = "https://rcktnl.site/i/B7b0j%2FERo8QSw0355vu%2Bx5n2QLG%2Bjb7A5zmR4Wk70ZnrMN%2Fwlztve60N0xKuAjtfDChCw8dDAZdKSsdaRiD4jqlNokoCFXo7oyAfDqRI9TvYJAmFBDi6K%2BgkmQ2EiOpsIPeqtmEkG12b5HUWku0qrpuE63bsbNRoVdlL095riHxOU7tmz8i9%2FP9jnAlEQORqS2MVddNdBfRZUfWCy6xNRV3XszU%3D"
	rocketV2SmartLink  = "https://rcktnl.site/i/CACRjqEwpXNtYXJ0oTGtc21hcnQgZml4dHVyZaEyrDE5OC41MS4xMDAuN6EzzQG7oTShdaIxOMKhNoKoaG9zdG5hbWWpMTI3LjAuMC4xpHBvcnTNAbuiMTMBojE0kYahMKlhLmV4YW1wbGWhMdURIPuhMtQQAaEz1BAUoTSrc25pLmV4YW1wbGWhNaRzbmkyojE1onB3ojE2oi94ojE3gqEwqWIuZXhhbXBsZaExUKIxOYOhMNkkMTExMTExMTEtMjIyMi0zMzMzLTQ0NDQtNTU1NTU1NTU1NTU1oTGpdi5leGFtcGxloTLNAbuiMjCBoTCrYWVzLTI1Ni1nY20%3D"
	rocketLegacyLink   = "rockettunnel://eyJjb25maWdzIjogW3sidHlwZSI6ICJodHRwX2RpcmVjdCIsICJuYW1lIjogInNhbXBsZSIsICJob3N0bmFtZSI6ICJoLmV4YW1wbGUiLCAicG9ydCI6IDgwODAsICJ1c2VybmFtZSI6ICJ1c2VyIiwgImF1dGgiOiAicGFzcyIsICJhdXRoX21ldGhvZCI6ICJiYXNpYyIsICJleHBvcnRhYmxlIjogdHJ1ZX1dfQ=="
	rocketV2LockedLink = "https://rcktnl.site/i/C1oOLCfjA8VOVTD59XrOX0hxHMJ1eXFw66nPtYWSuZh4Rp4V6ntq00nFUZyIYuBPsnrCYMhy83df0VTzN%2Fi5OLkGU6bbHbEVO%2BNogA%3D%3D"
	rocketIssue11Link  = "https://rcktnl.site/i/Byxuu5nBA4SSw9f14GVIp3PnkBw9dRO3sKO%2FE98UpDA0TaNjQ2DIyrFjMp%2FS3e3nwyF14Uc%2FqlYPU6YLNuHnZEAFck%2Bjvs6DR2kbiAqLkGSDak5PdvwM5OnB9mVhiUEFt9m4nzCWtSAuslYIO56%2FPPo%2FJwRWiJuPg0HqrfvomB4CNTqVClHIpRqvwM0VXRUQtzeDPxkimxPPUCKYxXk41YEDzGVBGUMp72MWaWfmsg%3D%3D"
)

func rocketTestModule(t *testing.T) *modules.Module {
	t.Helper()
	mod := modules.Find(".rkt", "")
	if mod == nil {
		t.Fatal("no module registered for .rkt")
	}
	return mod
}

func rocketTestDecrypt(t *testing.T, fileName, content string) modules.Result {
	t.Helper()
	mod := rocketTestModule(t)
	res, err := mod.Decrypt(modules.Request{
		FileName: fileName,
		Data:     []byte(content),
	})
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !res.Echo {
		t.Error("output must be echoed")
	}
	return res
}

func TestRocketTunnelSampleLink(t *testing.T) {
	res := rocketTestDecrypt(t, "profile.rkt", rocketSampleLink)
	if res.FileName != "profile.txt" {
		t.Errorf("output name = %q, want profile.txt", res.FileName)
	}
	for _, want := range []string{
		"// ---- RocketTunnel profile ----",
		"// wire version: 1",
		"// locked: yes (static-key XOR obfuscation, seed 0xb6)",
		"// compressed: yes (zlib)",
		"// configs: 1",
		"// config 1: http_direct \"@oPeNFree_NeT🇨🇭\" at ch-zur.pvdata.host:8080 (basic)",
		"\"type\": \"http_direct\"",
		"\"name\": \"@oPeNFree_NeT🇨🇭\"",
		"\"hostname\": \"ch-zur.pvdata.host\"",
		"\"port\": 8080",
		"\"username\": \"CTkNm2q9FZ9Fa2xHGW3dRy4u\"",
		"\"auth\": \"1MVNPLUS-MojiVPN\"",
		"\"auth_method\": \"basic\"",
		"\"hostname\": \"127.0.0.1\"",
	} {
		if !strings.Contains(res.Text, want) {
			t.Errorf("output is missing %q\n%s", want, res.Text)
		}
	}
}

func TestRocketTunnelV2SmartLink(t *testing.T) {
	res := rocketTestDecrypt(t, "smart.rkt", rocketV2SmartLink)
	for _, want := range []string{
		"// wire version: 2",
		"// locked: no",
		"// compressed: no",
		"// configs: 1",
		"// config 1: smart \"smart fixture\" at 198.51.100.7:443 [no re-export]",
		"\"v\": 1",
		"\"password\": \"pw\"",
		"\"path\": \"/x\"",
		"\"host\": \"a.example\"",
		"\"port\": 8443",
		"\"flag\": 1",
		"\"delay\": 20",
		"\"server_name\": \"sni.example\"",
		"\"sni\": \"sni2\"",
		"\"uuid\": \"11111111-2222-3333-4444-555555555555\"",
		"\"method\": \"aes-256-gcm\"",
		"\"exportable\": false",
	} {
		if !strings.Contains(res.Text, want) {
			t.Errorf("output is missing %q\n%s", want, res.Text)
		}
	}
}

func TestRocketTunnelV2LockedLink(t *testing.T) {
	res := rocketTestDecrypt(t, "locked.rkt", rocketV2LockedLink)
	for _, want := range []string{
		"// wire version: 2",
		"// locked: yes (static-key XOR obfuscation, seed 0x5a)",
		"// compressed: yes (zlib)",
		"// config 1: http_direct \"sample\" at h.example:8080 (basic)",
		"\"auth\": \"pass\"",
	} {
		if !strings.Contains(res.Text, want) {
			t.Errorf("output is missing %q\n%s", want, res.Text)
		}
	}
}

func TestRocketTunnelIssue11HostExts(t *testing.T) {
	res := rocketTestDecrypt(t, "issue11.rkt", rocketIssue11Link)
	for _, want := range []string{
		"// wire version: 1",
		"// locked: yes (static-key XOR obfuscation, seed 0x2c)",
		"// compressed: yes (zlib)",
		"// configs: 1",
		"// config 1: smart \"🔱 BugFreeNet #4.1 🔱\" [no re-export]",
		"\"type\": \"smart\"",
		"\"name\": \"🔱 BugFreeNet #4.1 🔱\"",
		"\"username\": \"a\"",
		"\"v\": 1",
		"\"host\": \"88.218.18.115\"",
		"\"port\": 80",
		"\"flag\": 17",
		"\"delay\": 0",
		"\"host\": \"syncdn10.click\"",
		"\"delay\": 10",
		"\"host\": \"syncdn12.click\"",
		"\"delay\": 15",
		"\"host\": \"syncdn13.click\"",
		"\"delay\": 20",
		"\"password\": \"a\"",
		"\"path\": \"/pn6qzzt337qq\"",
		"\"fallback\": {",
		"\"host\": \"f\"",
		"\"port\": 1",
		"\"exportable\": false",
	} {
		if !strings.Contains(res.Text, want) {
			t.Errorf("output is missing %q\n%s", want, res.Text)
		}
	}
}

func TestRocketTunnelLegacyLink(t *testing.T) {
	res := rocketTestDecrypt(t, "legacy.rkt", rocketLegacyLink)
	if res.FileName != "legacy.txt" {
		t.Errorf("output name = %q, want legacy.txt", res.FileName)
	}
	for _, want := range []string{
		"// ---- RocketTunnel profile ----",
		"// link type: legacy JSON (c)",
		"// locked: no",
		"// configs: 1",
		"// config 1: http_direct \"sample\" at h.example:8080 (basic)",
		"\"hostname\": \"h.example\"",
		"\"auth\": \"pass\"",
	} {
		if !strings.Contains(res.Text, want) {
			t.Errorf("output is missing %q\n%s", want, res.Text)
		}
	}
}

func TestRocketTunnelTxtOutputName(t *testing.T) {
	res := rocketTestDecrypt(t, "saved.txt", rocketSampleLink)
	if res.FileName != "saved.txt" {
		t.Errorf("output name = %q, want saved.txt", res.FileName)
	}
}

func TestRocketTunnelLookupUniversalLink(t *testing.T) {
	mod, proto, _ := modules.Lookup("saved.txt", []byte(rocketSampleLink))
	if mod == nil || mod.Extension != ".rkt" {
		t.Fatalf("Lookup module = %v, want the .rkt module", mod)
	}
	if proto != "rockettunnel" {
		t.Errorf("Lookup proto = %q, want rockettunnel", proto)
	}

	if mod, _, _ := modules.Lookup("saved.txt", []byte("https://example.com/i/abc")); mod != nil {
		t.Errorf("foreign https link matched %q", mod.Name)
	}
	if mod := modules.MatchContent([]byte("just some text")); mod != nil {
		t.Errorf("plain text matched %q", mod.Name)
	}
}

func TestRocketTunnelPayloadOnlyRequest(t *testing.T) {
	mod := rocketTestModule(t)
	res, err := mod.Decrypt(modules.Request{
		FileName: "clipboard.rkt",
		Proto:    "rockettunnel",
		Payload:  strings.TrimPrefix(rocketLegacyLink, "rockettunnel://"),
	})
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !strings.Contains(res.Text, "\"hostname\": \"h.example\"") {
		t.Errorf("payload-only request was not decoded:\n%s", res.Text)
	}
}

func TestRocketTunnelBadInputs(t *testing.T) {
	mod := rocketTestModule(t)
	cases := map[string]struct {
		content string
		want    string
	}{
		"unsupported version": {rocketURL(t, []byte{3 << 2, 0}), "unsupported AstroConfig wire version 3"},
		"short header":        {rocketURL(t, []byte{4}), "buffer too short"},
		"bad base64":          {"https://rcktnl.site/i/!!!notbase64!!!", "base64"},
		"bad domain":          {"https://example.com/i/AAAA", "unsupported link domain"},
		"bad scheme":          {"vless://abc", "unsupported scheme"},
		"bad json":            {"https://rcktnl.site/c/bm90LWpzb24=", "JSON"},
	}
	for name, tc := range cases {
		_, err := mod.Decrypt(modules.Request{FileName: "bad.rkt", Data: []byte(tc.content)})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want substring %q", name, err, tc.want)
		}
	}
}

func rocketURL(t *testing.T, raw []byte) string {
	t.Helper()
	return "https://rcktnl.site/i/" + base64.StdEncoding.EncodeToString(raw)
}
