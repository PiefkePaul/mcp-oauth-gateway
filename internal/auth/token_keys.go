package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// tokenKeyPrefix marks a map key of the store as the hash of a token.
// Tokens themselves are base64url and never contain a colon.
const tokenKeyPrefix = "sha256:"

// tokenKey is the key under which the store keeps the record of a session
// token, authorization code, access token or refresh token: its SHA-256
// hash. The tokens are long random values, so a plain hash is enough, and
// whoever reads the decrypted store cannot use what they find there.
func tokenKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return tokenKeyPrefix + hex.EncodeToString(sum[:])
}

// hashStoredTokens moves the entries of a store written before tokens were
// kept as hashes to their hash and drops the copy of the token inside the
// record. Nobody is signed out by it. It reports whether anything changed.
func hashStoredTokens(data *storeData) bool {
	changed := false
	if rekeyTokens(data.Sessions, func(r *sessionRecord) { r.Token = "" }) {
		changed = true
	}
	if rekeyTokens(data.AuthCodes, func(r *authCodeRecord) { r.Code = "" }) {
		changed = true
	}
	if rekeyTokens(data.AccessTokens, func(r *accessTokenRecord) { r.Token = "" }) {
		changed = true
	}
	if rekeyTokens(data.RefreshTokens, func(r *refreshTokenRecord) { r.Token = "" }) {
		changed = true
	}
	return changed
}

func rekeyTokens[R any](records map[string]*R, forget func(*R)) bool {
	changed := false
	for key, record := range records {
		if strings.HasPrefix(key, tokenKeyPrefix) {
			continue
		}
		delete(records, key)
		if record == nil {
			changed = true
			continue
		}
		forget(record)
		records[tokenKey(key)] = record
		changed = true
	}
	return changed
}
