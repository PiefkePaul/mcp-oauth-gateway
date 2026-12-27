package webui

// HTMLCacheControl is the Cache-Control value of every HTML page of the
// gateway.
//
// "no-store": the pages show account data (e-mail address, CSRF token) or
// depend on the session, also the public ones once a user is signed in.
//
// "no-transform" tells proxies in front of the gateway to deliver the page
// unchanged. Without it Cloudflare's "Email Address Obfuscation" replaces
// every e-mail address in the HTML with a "[email protected]" link and adds
// a script that turns it back. The pages forbid foreign scripts in their
// Content-Security-Policy, so the address would stay unreadable.
const HTMLCacheControl = "no-store, no-transform"
