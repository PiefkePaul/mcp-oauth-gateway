package webui

import (
	"embed"
	"net/http"
	"strings"
)

// FontsPath is where the gateway serves its font files. It lies under
// /account, which no route may use as its path prefix.
const FontsPath = "/account/fonts/"

// The IBM Plex files are the "latin" subset from the npm packages
// @fontsource/ibm-plex-sans and @fontsource/ibm-plex-mono 6.0.1 (SIL Open
// Font License 1.1, see fonts/LICENSE.txt). They ship inside the binary so
// that no page loads anything from another host.
//
//go:embed fonts/*.woff2 fonts/LICENSE.txt
var fontFiles embed.FS

// FontFaces declares the IBM Plex family used throughout the design system
// with the files the gateway serves itself under FontsPath.
const FontFaces = `<style>
  @font-face { font-family: "IBM Plex Sans"; font-style: normal; font-weight: 400; font-display: swap; src: url("/account/fonts/ibm-plex-sans-latin-400-normal.woff2") format("woff2"); }
  @font-face { font-family: "IBM Plex Sans"; font-style: normal; font-weight: 500; font-display: swap; src: url("/account/fonts/ibm-plex-sans-latin-500-normal.woff2") format("woff2"); }
  @font-face { font-family: "IBM Plex Sans"; font-style: normal; font-weight: 600; font-display: swap; src: url("/account/fonts/ibm-plex-sans-latin-600-normal.woff2") format("woff2"); }
  @font-face { font-family: "IBM Plex Sans"; font-style: normal; font-weight: 700; font-display: swap; src: url("/account/fonts/ibm-plex-sans-latin-700-normal.woff2") format("woff2"); }
  @font-face { font-family: "IBM Plex Mono"; font-style: normal; font-weight: 400; font-display: swap; src: url("/account/fonts/ibm-plex-mono-latin-400-normal.woff2") format("woff2"); }
  @font-face { font-family: "IBM Plex Mono"; font-style: normal; font-weight: 500; font-display: swap; src: url("/account/fonts/ibm-plex-mono-latin-500-normal.woff2") format("woff2"); }
  @font-face { font-family: "IBM Plex Mono"; font-style: normal; font-weight: 600; font-display: swap; src: url("/account/fonts/ibm-plex-mono-latin-600-normal.woff2") format("woff2"); }
</style>`

// ServeFont answers requests under FontsPath with an embedded font file or
// the fonts' license. Anything else is not found; there is no directory
// listing.
func ServeFont(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "unsupported method", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, FontsPath)
	contentType := ""
	switch {
	case name == "LICENSE.txt":
		contentType = "text/plain; charset=utf-8"
	case strings.HasSuffix(name, ".woff2") && !strings.ContainsAny(name, `/\`):
		contentType = "font/woff2"
	default:
		http.NotFound(w, r)
		return
	}
	data, err := fontFiles.ReadFile("fonts/" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// The files only change with a new image, and a new file would get a
	// new name. A day keeps repeat visits fast without pinning them.
	w.Header().Set("Cache-Control", "public, max-age=86400")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(data)
}
