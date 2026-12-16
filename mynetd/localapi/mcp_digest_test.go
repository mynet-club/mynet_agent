package localapi

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"testing/fstest"
)

func TestMCPToolsDigestDeterministic(t *testing.T) {
	d1 := MCPToolsDigest()
	d2 := MCPToolsDigest()
	if len(d1) != 64 {
		t.Fatalf("expected 64-hex digest, got %q", d1)
	}
	if d1 != d2 {
		t.Fatalf("digest not deterministic: %s vs %s", d1, d2)
	}

	// Order independence & schema change sensitivity
	toolsA := []mcpToolDef{
		{Name: "b_tool", Description: "desc b", InputSchema: map[string]any{"type": "object", "properties": map[string]any{"x": map[string]any{"type": "string"}}}},
		{Name: "a_tool", Description: "desc a", InputSchema: map[string]any{"type": "object", "properties": map[string]any{}}},
	}
	toolsB := []mcpToolDef{toolsA[1], toolsA[0]}
	if computeMCPToolsDigest("2024-11-05", toolsA) != computeMCPToolsDigest("2024-11-05", toolsB) {
		t.Fatalf("digest must be independent of slice order")
	}
	toolsC := []mcpToolDef{
		toolsA[0],
		{Name: "a_tool", Description: "desc a changed", InputSchema: map[string]any{"type": "object", "properties": map[string]any{}}},
	}
	if computeMCPToolsDigest("2024-11-05", toolsA) == computeMCPToolsDigest("2024-11-05", toolsC) {
		t.Fatalf("digest must change when tool description changes")
	}
}

func TestComputeFSTreeSHA256MatchesBuildSourcesAlgorithm(t *testing.T) {
	memFS := fstest.MapFS{
		"index.html":    &fstest.MapFile{Data: []byte("<html>ok</html>")},
		"assets/app.js": &fstest.MapFile{Data: []byte("console.log(1)")},
	}
	got := computeFSTreeSHA256(memFS)
	hApp := sha256.Sum256([]byte("console.log(1)"))
	hIdx := sha256.Sum256([]byte("<html>ok</html>"))
	manifest := hex.EncodeToString(hApp[:]) + "  ./assets/app.js\n" +
		hex.EncodeToString(hIdx[:]) + "  ./index.html\n"
	wantSum := sha256.Sum256([]byte(manifest))
	want := hex.EncodeToString(wantSum[:])
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}
