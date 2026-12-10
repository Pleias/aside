package fetch

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var errDestination = errors.New("fetch destination not allowed")

type Destinations struct {
	allPublic bool
	origins   map[string]struct{}
}

func NewDestinations(origins []string) (*Destinations, error) {
	if len(origins) == 0 {
		return nil, errDestination
	}
	if len(origins) == 1 && strings.TrimSpace(origins[0]) == "*" {
		return &Destinations{allPublic: true}, nil
	}
	d := &Destinations{origins: make(map[string]struct{}, len(origins))}
	for _, item := range origins {
		s := strings.TrimSpace(item)
		u, err := url.Parse(s)
		if err != nil || strings.ContainsAny(s, "#%") || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.ForceQuery {
			return nil, errDestination
		}
		key := origin(u)
		if key == "" {
			return nil, errDestination
		}
		d.origins[key] = struct{}{}
	}
	return d, nil
}

var dnsLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
var numericLabel = regexp.MustCompile(`(?i)^(0x[0-9a-f]+|[0-9]+)$`)

func validDNSName(host string) bool {
	if len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return !numericLabel.MatchString(labels[len(labels)-1])
}

func validPort(port string) bool {
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n != 0 && strconv.FormatUint(n, 10) == port
}

func origin(u *url.URL) string {
	if u == nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Opaque != "" || u.OmitHost || u.Fragment != "" || u.RawFragment != "" {
		return ""
	}
	path := u.EscapedPath()
	if (path != "" && path[0] != '/') || (u.RawPath != "" && u.RawPath != path) || strings.Contains(u.Path, `\`) {
		return ""
	}
	for i := 0; i < len(u.RawQuery); i++ {
		b := u.RawQuery[i]
		if b <= 32 || b == 127 || b == '#' || b == '\\' {
			return ""
		}
	}
	if _, err := url.QueryUnescape(u.RawQuery); err != nil {
		return ""
	}
	host := u.Hostname()
	authority := host
	if ip, err := netip.ParseAddr(host); err == nil {
		if !publicAddress(ip) {
			return ""
		}
		if ip.Is6() {
			authority = "[" + host + "]"
		}
		host = ip.String()
	} else if !validDNSName(host) {
		return ""
	}
	port := u.Port()
	if port != "" {
		if !validPort(port) {
			return ""
		}
		authority += ":" + port
	} else if u.Scheme == "https" {
		port = "443"
	} else {
		port = "80"
	}
	if u.Host != authority {
		return ""
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(host), port)
}

// Check validates the target before it applies the origin policy. Send checks every resolved address before it opens a tunnel.
func (d *Destinations) Check(u *url.URL) error {
	key := origin(u)
	if d == nil || key == "" {
		return errDestination
	}
	if _, listed := d.origins[key]; !listed && !d.allPublic {
		return errDestination
	}
	return nil
}

// Global unicast alone includes private, transition, and special-purpose networks.
var specialNetworks = func() []netip.Prefix {
	var prefixes []netip.Prefix
	for _, s := range strings.Fields(`0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.31.196.0/24 192.52.193.0/24 192.88.99.0/24 192.168.0.0/16 192.175.48.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 2001::/23 2001:db8::/32 2002::/16 2620:4f:8000::/48 3ffe::/16 3fff::/20`) {
		prefixes = append(prefixes, netip.MustParsePrefix(s))
	}
	return prefixes
}()
var globalIPv6 = netip.MustParsePrefix("2000::/3")

func publicAddress(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.Zone() != "" || ip.Is6() && !globalIPv6.Contains(ip) {
		return false
	}
	for _, p := range specialNetworks {
		if p.Contains(ip) {
			return false
		}
	}
	if ip.Is6() {
		b := ip.As16()
		if (b[8] == 0 || b[8] == 2) && b[9] == 0 && b[10] == 0x5e && b[11] == 0xfe {
			return false
		}
	}
	return true
}

func numericEndpoint(ctx context.Context, u *url.URL) (string, error) {
	host := u.Hostname()
	ip, err := netip.ParseAddr(host)
	if err != nil {
		resolver := net.Resolver{PreferGo: true, StrictErrors: true}
		ips, err := resolver.LookupNetIP(ctx, "ip", host+".")
		if err != nil {
			return "", err
		}
		if len(ips) == 0 {
			return "", errDestination
		}
		for _, addr := range ips {
			if !publicAddress(addr) {
				return "", errDestination
			}
		}
		ip = ips[0]
	}
	if !publicAddress(ip) {
		return "", errDestination
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(ip.String(), port), nil
}
