package front

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/pair"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Profile is the ingress in front of Bridge (spec/operations.md, section 1). It decides which header
// holds the client's address.
type Profile string

// The three profiles.
const (
	Caddy      Profile = "caddy"
	Cloudflare Profile = "cloudflare"
	Tailscale  Profile = "tailscale"
)

// AddressHeader is the one header the profile reads the client's address from (spec/api.md, section 1).
func (p Profile) AddressHeader() string {
	if p == Cloudflare {
		return "CF-Connecting-IP"
	}
	return "X-Forwarded-For"
}

// tailscaleAdminPort is the admin page's port on the tailnet name.
const tailscaleAdminPort = ":8443"

// Settings are the LNB_ variables (spec/operations.md, section 2).
type Settings struct {
	// Name is the installation's name: the core's container, the start of each ingress container's
	// name and the Tailscale node. It is bridge unless a second installation on the host sets another.
	Name          string
	Profile       Profile
	PhoneHost     string // the phone API's name, without a port
	AdminHost     string // the admin page's name; with :8443 in tailscale
	AdminLoopback bool   // listen on 8789 for the host's own 127.0.0.1:8788

	// AccessConfirmed is the owner's word that Cloudflare Access guards the admin name. Bridge can't
	// see it, so until then status warns in the cloudflare profile.
	AccessConfirmed bool

	// GoCardlessSandbox lets the admin page and a sync reach GoCardless's synthetic bank, country XX.
	// It is for testing an installation without a real bank; status warns while it is on.
	GoCardlessSandbox bool
}

// DefaultName is the installation's name when LNB_NAME is unset.
const DefaultName = "bridge"

// validName is a DNS label, which suits both a container's name and a Tailscale node's.
var validName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Container is the core's container name, for the `docker exec -it <name> lnbridge …` hints. Settings
// that were never read give the default.
func (s Settings) Container() string {
	if s.Name == "" {
		return DefaultName
	}
	return s.Name
}

// NameFrom is the installation's name for a hint printed without the settings, such as lnbridge's
// usage: LNB_NAME if it is valid, otherwise the default.
func NameFrom(getenv func(string) string) string {
	if n := getenv(EnvName); validName.MatchString(n) {
		return n
	}
	return DefaultName
}

// AccessUnconfirmed reports whether status must warn that nothing may guard the admin page.
func (s Settings) AccessUnconfirmed() bool {
	return s.Profile == Cloudflare && !s.AccessConfirmed
}

// The variables' names.
const (
	EnvName          = "LNB_NAME"
	EnvProfile       = "LNB_PROFILE"
	EnvPhoneHost     = "LNB_PHONE_HOST"
	EnvAdminHost     = "LNB_ADMIN_HOST"
	EnvAdminLoopback = "LNB_ADMIN_LOOPBACK"
	EnvAccess        = "LNB_ACCESS_CONFIRMED"
	EnvGCSandbox     = "LNB_GOCARDLESS_SANDBOX"
)

// SettingsFrom reads and checks the settings. Front refuses to start on an invalid one.
func SettingsFrom(getenv func(string) string) (Settings, error) {
	s := Settings{
		Name:      getenv(EnvName),
		Profile:   Profile(getenv(EnvProfile)),
		PhoneHost: getenv(EnvPhoneHost),
		AdminHost: getenv(EnvAdminHost),
	}
	switch {
	case s.Name == "":
		s.Name = DefaultName
	case !validName.MatchString(s.Name):
		return Settings{}, fmt.Errorf("%s must be lowercase letters, digits and inner hyphens, at most 63, not %q", EnvName, s.Name)
	}
	switch s.Profile {
	case Caddy, Cloudflare, Tailscale:
	default:
		return Settings{}, fmt.Errorf("%s must be caddy, cloudflare or tailscale, not %q", EnvProfile, s.Profile)
	}
	// The phone API's name becomes the origin in the pairing QR, so it follows that rule.
	if !pair.ValidOrigin("https://" + s.PhoneHost) {
		return Settings{}, fmt.Errorf("%s must be a lowercase DNS name with a dot and no port, not %q", EnvPhoneHost, s.PhoneHost)
	}
	name, port := s.AdminHost, ""
	if i := strings.LastIndexByte(name, ':'); i >= 0 {
		name, port = name[:i], name[i:]
	}
	if !wire.ValidDNSName(name) {
		return Settings{}, fmt.Errorf("%s must be a lowercase DNS name with a dot, not %q", EnvAdminHost, s.AdminHost)
	}
	switch {
	case s.Profile == Tailscale && port != tailscaleAdminPort:
		return Settings{}, fmt.Errorf("%s must end in %s with the tailscale profile, not %q", EnvAdminHost, tailscaleAdminPort, s.AdminHost)
	case s.Profile != Tailscale && port != "":
		return Settings{}, fmt.Errorf("%s takes no port with the %s profile, not %q", EnvAdminHost, s.Profile, s.AdminHost)
	}
	switch getenv(EnvAdminLoopback) {
	case "", "0":
	case "1":
		if s.Profile == Tailscale {
			return Settings{}, fmt.Errorf("%s=1 is for the caddy and cloudflare profiles", EnvAdminLoopback)
		}
		s.AdminLoopback = true
	default:
		return Settings{}, fmt.Errorf("%s must be 0 or 1, not %q", EnvAdminLoopback, getenv(EnvAdminLoopback))
	}
	// Other profiles ignore it, so switching away from cloudflare needs no change here.
	switch getenv(EnvAccess) {
	case "", "0":
	case "1":
		s.AccessConfirmed = true
	default:
		return Settings{}, fmt.Errorf("%s must be 0 or 1, not %q", EnvAccess, getenv(EnvAccess))
	}
	switch getenv(EnvGCSandbox) {
	case "", "0":
	case "1":
		s.GoCardlessSandbox = true
	default:
		return Settings{}, fmt.Errorf("%s must be 0 or 1, not %q", EnvGCSandbox, getenv(EnvGCSandbox))
	}
	return s, nil
}
