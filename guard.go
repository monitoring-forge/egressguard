// Package egressguard provides an IP-aware dialer for preventing connections to
// local and non-public destinations (for example, when making requests to
// user-supplied URLs).
package egressguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// ErrBlocked is returned when a destination resolves to a blocked address.
var ErrBlocked = errors.New("egressguard: destination address is blocked")

// Option configures a Guard.
type Option func(*config) error

// ContextDialer is implemented by net.Dialer and custom context-aware dialers.
type ContextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// Guard resolves destinations, checks every resulting IP address, and dials
// the checked addresses directly so DNS is not looked up a second time.
type Guard struct {
	resolver *net.Resolver
	lookup   func(context.Context, string, string) ([]net.IPAddr, error)
	dialer   ContextDialer
	allow    []netip.Prefix
	deny     []netip.Prefix
	localIPs map[netip.Addr]struct{}
}

type config struct {
	resolver                  *net.Resolver
	dialer                    ContextDialer
	lookup                    func(context.Context, string, string) ([]net.IPAddr, error)
	allow                     []netip.Prefix
	deny                      []netip.Prefix
	includeInterfaceAddresses bool
}

// New creates a Guard. By default it blocks loopback, private, link-local,
// unspecified, multicast, and other non-public/special-use IP ranges.
func New(options ...Option) (*Guard, error) {
	c := config{resolver: net.DefaultResolver, dialer: &net.Dialer{Timeout: 10 * time.Second}}
	for _, option := range options {
		if option == nil {
			return nil, errors.New("egressguard: nil option")
		}
		if err := option(&c); err != nil {
			return nil, err
		}
	}
	if c.resolver == nil {
		c.resolver = net.DefaultResolver
	}
	if c.dialer == nil {
		c.dialer = &net.Dialer{Timeout: 10 * time.Second}
	}
	if c.lookup == nil {
		c.lookup = func(ctx context.Context, _, host string) ([]net.IPAddr, error) {
			return c.resolver.LookupIPAddr(ctx, host)
		}
	}
	deny := append(defaultDeniedPrefixes(), c.deny...)
	local := make(map[netip.Addr]struct{})
	if c.includeInterfaceAddresses {
		addresses, err := net.InterfaceAddrs()
		if err != nil {
			return nil, fmt.Errorf("egressguard: list interface addresses: %w", err)
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil {
				local[prefix.Addr().Unmap()] = struct{}{}
			}
		}
	}
	return &Guard{resolver: c.resolver, lookup: c.lookup, dialer: c.dialer, allow: c.allow, deny: deny, localIPs: local}, nil
}

// WithResolver sets the resolver used for hostnames.
func WithResolver(resolver *net.Resolver) Option {
	return func(c *config) error { c.resolver = resolver; return nil }
}

// WithDialer sets the underlying dialer. Its Control, LocalAddr, and other
// settings are preserved when dialing each validated IP address.
func WithDialer(dialer ContextDialer) Option {
	return func(c *config) error { c.dialer = dialer; return nil }
}

// WithLookupIP replaces DNS lookup. It is primarily useful for deterministic
// tests and applications with a custom resolver.
func WithLookupIP(lookup func(context.Context, string, string) ([]net.IPAddr, error)) Option {
	return func(c *config) error {
		if lookup == nil {
			return errors.New("egressguard: nil lookup function")
		}
		c.lookup = lookup
		return nil
	}
}

// WithInterfaceAddresses adds the machine's current interface IP addresses to
// the blocked set. This supplements the default blocked ranges.
func WithInterfaceAddresses() Option {
	return func(c *config) error { c.includeInterfaceAddresses = true; return nil }
}

// WithAllowedAddresses adds IP addresses or CIDRs that may be contacted even
// when they fall in a default or additional blocked range. Explicit allow rules
// take precedence over deny rules.
func WithAllowedAddresses(addresses ...string) Option { return prefixesOption("allow", addresses) }

// WithDeniedAddresses adds IP addresses or CIDRs to the blocked set.
func WithDeniedAddresses(addresses ...string) Option { return prefixesOption("deny", addresses) }

func prefixesOption(kind string, values []string) Option {
	return func(c *config) error {
		for _, value := range values {
			p, err := parsePrefix(value)
			if err != nil {
				return fmt.Errorf("egressguard: invalid %s address %q: %w", kind, value, err)
			}
			if kind == "allow" {
				c.allow = append(c.allow, p)
			} else {
				c.deny = append(c.deny, p)
			}
		}
		return nil
	}
}

func parsePrefix(value string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Masked(), nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.WithZone("").Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// Check resolves host and rejects it if any returned address is blocked.
// Requiring all answers to be allowed prevents mixed public/private DNS
// responses from being used to bypass the policy.
func (g *Guard) Check(ctx context.Context, host string) error {
	_, err := g.resolve(ctx, host)
	return err
}

// DialContext resolves, validates, then connects to the resolved IP addresses
// directly. address must be a host:port pair.
func (g *Guard) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("egressguard: invalid address %q: %w", address, err)
	}
	ips, err := g.resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ip := range ips {
		conn, err := g.dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// ControlContext is a net.Dialer.ControlContext-compatible hook that checks
// the socket destination immediately before the connection is made. It is
// intended for use as net.Dialer{ControlContext: guard.ControlContext}.
//
// DialContext already performs this policy check before dialing. This hook is
// useful when configuring a net.Dialer for use elsewhere. The hook rejects
// addresses that are not IP-literal host:port pairs because the destination
// must be unambiguous at socket creation time.
func (g *Guard) ControlContext(_ context.Context, network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("egressguard: invalid dial address %q: %w", address, err)
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return fmt.Errorf("egressguard: dial address %q is not an IP address", address)
	}
	ip = ip.Unmap()
	if g.blocked(ip) {
		return fmt.Errorf("%w: %s (%s)", ErrBlocked, ip, network)
	}
	return nil
}

func (g *Guard) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if strings.TrimSpace(host) == "" {
		return nil, errors.New("egressguard: empty host")
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		addr = addr.Unmap()
		if g.blocked(addr) {
			return nil, fmt.Errorf("%w: %s", ErrBlocked, addr)
		}
		return []netip.Addr{addr}, nil
	}
	resolved, err := g.lookup(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("egressguard: resolve %q: %w", host, err)
	}
	if len(resolved) == 0 {
		return nil, fmt.Errorf("egressguard: resolve %q: no IP addresses", host)
	}
	ips := make([]netip.Addr, 0, len(resolved))
	for _, result := range resolved {
		addr, ok := netip.AddrFromSlice(result.IP)
		if !ok {
			return nil, fmt.Errorf("egressguard: resolver returned invalid IP for %q", host)
		}
		if addr.Is6() && result.Zone != "" {
			addr = addr.WithZone(result.Zone)
		}
		addr = addr.Unmap()
		if g.blocked(addr) {
			return nil, fmt.Errorf("%w: %s resolved from %q", ErrBlocked, addr, host)
		}
		ips = append(ips, addr)
	}
	return ips, nil
}

func (g *Guard) blocked(addr netip.Addr) bool {
	addr = addr.WithZone("")
	for _, prefix := range g.allow {
		if prefix.Contains(addr) {
			return false
		}
	}
	if isWellKnownNAT64Address(addr) {
		v4 := embeddedNAT64IPv4(addr)
		if g.blocked(v4) {
			return true
		}
	}
	if _, ok := g.localIPs[addr]; ok {
		return true
	}
	for _, prefix := range g.deny {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func defaultDeniedPrefixes() []netip.Prefix {
	values := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32",
		"2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	}
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		p, _ := netip.ParsePrefix(value)
		prefixes = append(prefixes, p)
	}
	return prefixes
}

var wellKnownNAT64Prefix = netip.MustParsePrefix("64:ff9b::/96")

func isWellKnownNAT64Address(addr netip.Addr) bool {
	return addr.Is6() && wellKnownNAT64Prefix.Contains(addr)
}

func embeddedNAT64IPv4(addr netip.Addr) netip.Addr {
	bytes := addr.As16()
	return netip.AddrFrom4([4]byte{bytes[12], bytes[13], bytes[14], bytes[15]})
}
