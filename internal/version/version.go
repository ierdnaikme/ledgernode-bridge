// Package version names this build of Bridge. The release build sets Bridge with the linker:
// -ldflags "-X github.com/ierdnaikme/ledgernode-bridge/internal/version.Bridge=1.2.3".
package version

// Bridge is this build's version. A change of it ends the states a reject left (spec/outbox.md,
// section 7), so a development build has a name of its own.
var Bridge = "0.0.0-dev"
