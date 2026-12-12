# egressguard

`egressguard` is a small Go package for preventing SSRF-style connections to
local and non-public IP addresses. It resolves a hostname, checks every answer,
and dials one of those checked IPs directly to avoid a second DNS lookup.

By default it rejects private, loopback, link-local, deprecated site-local,
unspecified, multicast, and reserved/special-use IPv4 and IPv6 ranges.
Hostnames with a mixture of public and blocked answers are rejected as a
whole. IPv6 addresses using the NAT64 Well-Known Prefix (`64:ff9b::/96`) are
checked against the policy for their embedded IPv4 address; this blocks
translated private destinations while allowing translated public destinations.
IPv6 zone identifiers (for example, `fe80::1%eth0`) are accepted, excluded
from policy matching, and preserved when dialing.

## Usage

Use `Guard.DialContext` as the dialer for an HTTP transport:

```go
guard, err := egressguard.New(
    egressguard.WithInterfaceAddresses(),
    egressguard.WithDeniedAddresses("203.0.113.0/24"),
)
if err != nil {
    return err
}

transport := &http.Transport{DialContext: guard.DialContext}
client := &http.Client{Transport: transport}
_ = client
```

Functional options:

* `WithInterfaceAddresses()` also blocks IPs assigned to the local machine's
  network interfaces.
* `WithAllowedAddresses(...)` permits specific IPs or CIDRs, including ranges
  blocked by default. Explicit allow rules take precedence over deny rules.
* `WithDeniedAddresses(...)` adds blocked IPs or CIDRs.
* `WithResolver(...)` and `WithDialer(...)` supply custom resolver/dialer
  implementations.

`Guard.ControlContext` can also be assigned to `net.Dialer.ControlContext` to
check the destination immediately before a socket connection is made:

```go
guard, err := egressguard.New()
if err != nil {
    return err
}

dialer := &net.Dialer{ControlContext: guard.ControlContext}
```

This hook expects the address passed by `net.Dialer` to contain an IP literal
and port. It rejects hostnames because the destination must be unambiguous at
the point of socket creation. `Guard.DialContext` already checks resolved IPs
and dials those IPs directly, so the hook is mainly useful when the configured
`net.Dialer` is also used independently.

`Guard.Check(ctx, host)` can be used for a policy check without connecting.
For connection safety, use `DialContext`; checking a hostname separately and
then dialing it with another client can reintroduce a DNS time-of-check/time-of-
use gap.

## Tests

```sh
go test ./...
```
