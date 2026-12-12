package egressguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

type recordingDialer struct{ network, address string }

func (d *recordingDialer) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	d.network, d.address = network, address
	return nil, nil
}

func lookupReturning(ips ...string) func(context.Context, string, string) ([]net.IPAddr, error) {
	return func(context.Context, string, string) ([]net.IPAddr, error) {
		result := make([]net.IPAddr, 0, len(ips))
		for _, value := range ips {
			result = append(result, net.IPAddr{IP: net.ParseIP(value)})
		}
		return result, nil
	}
}

func TestCheckBlocksDefaultRanges(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "10.2.3.4", "172.20.1.1", "192.168.1.5", "169.254.1.2", "100.64.0.1", "::1", "fc00::1", "fe80::1", "fec0::1", "2001:db8::1", "224.0.0.1"} {
		t.Run(address, func(t *testing.T) {
			g, err := New(WithLookupIP(lookupReturning(address)))
			if err != nil {
				t.Fatal(err)
			}
			if err := g.Check(context.Background(), "target.example"); !errors.Is(err, ErrBlocked) {
				t.Fatalf("Check() error = %v, want ErrBlocked", err)
			}
		})
	}
}

func TestNAT64AddressUsesEmbeddedIPv4Policy(t *testing.T) {
	tests := []struct {
		name    string
		address string
		wantErr bool
	}{
		{name: "embedded loopback", address: "64:ff9b::7f00:1", wantErr: true},
		{name: "embedded private", address: "64:ff9b::a00:1", wantErr: true},
		{name: "embedded public", address: "64:ff9b::808:808"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, err := New()
			if err != nil {
				t.Fatal(err)
			}
			err = g.Check(context.Background(), tt.address)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Check() error = %v, wantErr %t", err, tt.wantErr)
			}
		})
	}
}

func TestNAT64AddressUsesCustomIPv4Rules(t *testing.T) {
	g, err := New(WithDeniedAddresses("8.8.8.0/24"))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Check(context.Background(), "64:ff9b::808:808"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("Check() error = %v, want ErrBlocked", err)
	}
}

func TestZoneScopedIPv6IsCheckedAndPreservedForDial(t *testing.T) {
	g, err := New(WithAllowedAddresses("fe80::1/128"))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Check(context.Background(), "fe80::1%eth0"); err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	dialer := &recordingDialer{}
	g, err = New(WithAllowedAddresses("fe80::1/128"), WithDialer(dialer))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.DialContext(context.Background(), "tcp", "[fe80::1%eth0]:443"); err != nil {
		t.Fatalf("DialContext() error = %v", err)
	}
	if dialer.address != "[fe80::1%eth0]:443" {
		t.Fatalf("dial address = %q, want zone to be preserved", dialer.address)
	}
}

func TestCheckAllowsPublicAddress(t *testing.T) {
	g, err := New(WithLookupIP(lookupReturning("8.8.8.8", "1.1.1.1")))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Check(context.Background(), "target.example"); err != nil {
		t.Fatalf("Check() error = %v", err)
	}
}

func TestCheckBlocksMixedAnswers(t *testing.T) {
	g, err := New(WithLookupIP(lookupReturning("8.8.8.8", "127.0.0.1")))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Check(context.Background(), "mixed.example"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("Check() error = %v, want ErrBlocked", err)
	}
}

func TestAllowedAddressOverridesDefaultBlock(t *testing.T) {
	g, err := New(WithAllowedAddresses("127.0.0.1/32"), WithLookupIP(lookupReturning("127.0.0.1")))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Check(context.Background(), "local.example"); err != nil {
		t.Fatalf("Check() error = %v", err)
	}
}

func TestAdditionalDeniedAddress(t *testing.T) {
	g, err := New(WithDeniedAddresses("8.8.8.0/24"), WithLookupIP(lookupReturning("8.8.8.8")))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Check(context.Background(), "target.example"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("Check() error = %v, want ErrBlocked", err)
	}
}

func TestInvalidAddressOption(t *testing.T) {
	if _, err := New(WithAllowedAddresses("not-an-ip")); err == nil {
		t.Fatal("New() error = nil, want invalid address error")
	}
}

func TestLiteralAddressDoesNotResolve(t *testing.T) {
	called := false
	g, err := New(WithLookupIP(func(context.Context, string, string) ([]net.IPAddr, error) { called = true; return nil, nil }))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Check(context.Background(), "8.8.8.8"); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("lookup called for IP literal")
	}
}

func TestDialContextUsesResolvedIPWithoutSecondLookup(t *testing.T) {
	called := 0
	dialer := &recordingDialer{}
	g, err := New(
		WithAllowedAddresses("127.0.0.1/32"),
		WithLookupIP(func(context.Context, string, string) ([]net.IPAddr, error) {
			called++
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		}),
		WithDialer(dialer),
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = g.DialContext(context.Background(), "tcp", "test.example:443")
	if err != nil {
		t.Fatal(err)
	}
	if called != 1 {
		t.Fatalf("lookup calls = %d, want 1", called)
	}
	if dialer.network != "tcp" || dialer.address != "127.0.0.1:443" {
		t.Fatalf("dial target = %s %s, want tcp 127.0.0.1:443", dialer.network, dialer.address)
	}
}

func TestDialContextRejectsBeforeConnecting(t *testing.T) {
	g, err := New(WithLookupIP(lookupReturning("127.0.0.1")))
	if err != nil {
		t.Fatal(err)
	}
	_, err = g.DialContext(context.Background(), "tcp", "local.example:80")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("DialContext() error = %v, want ErrBlocked", err)
	}
}

func TestControlContextCanBeAssignedToNetDialer(t *testing.T) {
	g, err := New()
	if err != nil {
		t.Fatal(err)
	}
	dialer := &net.Dialer{ControlContext: g.ControlContext}
	if err := dialer.ControlContext(context.Background(), "tcp", "8.8.8.8:443", nil); err != nil {
		t.Fatalf("ControlContext() error = %v", err)
	}
	if err := dialer.ControlContext(context.Background(), "tcp", "127.0.0.1:443", nil); !errors.Is(err, ErrBlocked) {
		t.Fatalf("ControlContext() error = %v, want ErrBlocked", err)
	}
}

func TestControlContextRejectsHostname(t *testing.T) {
	g, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := g.ControlContext(context.Background(), "tcp", "example.com:443", nil); err == nil {
		t.Fatal("ControlContext() error = nil, want non-IP address error")
	}
}

func TestWithInterfaceAddressesIncludesHostAddress(t *testing.T) {
	g, err := New(WithInterfaceAddresses())
	if err != nil {
		t.Fatal(err)
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil {
			continue
		}
		if _, ok := g.localIPs[prefix.Addr().Unmap()]; !ok {
			t.Fatalf("interface IP %s not found in blocked addresses", prefix.Addr())
		}
	}
}
