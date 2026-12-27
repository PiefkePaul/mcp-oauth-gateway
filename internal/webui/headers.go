package webui

// Cache-Control values for the HTML pages of the gateway.
//
// "no-transform" tells proxies in front of the gateway to deliver the page
// unchanged. Without it Cloudflare's "Email Address Obfuscation" replaces
// every e-mail address in the HTML with a "[email protected]" link and adds
// a script that turns it back. The pages forbid foreign scripts in their
// Content-Security-Policy, so the address would stay unreadable.
const (
	// HTMLCacheControlPrivate is for pages that show account data.
	HTMLCacheControlPrivate = "no-store, no-transform"
	// HTMLCacheControlPublic is for pages without account data.
	HTMLCacheControlPublic = "no-transform"
)
