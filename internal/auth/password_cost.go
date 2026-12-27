package auth

import (
	"testing"

	"golang.org/x/crypto/bcrypt"
)

// passwordHashCost is the bcrypt cost for new password hashes. Test binaries
// use the cheapest cost: with the race detector a hash at the normal cost
// takes about a second, and the suites hash several hundred passwords.
// testing.Testing is false in every binary that "go test" did not build, so
// the gateway itself always hashes at the normal cost.
func passwordHashCost() int {
	if testing.Testing() {
		return bcrypt.MinCost
	}
	return bcrypt.DefaultCost
}
