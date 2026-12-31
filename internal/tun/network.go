package tun

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
)

// savedRoutes stores the original default route so TeardownRoutes can restore it.
var savedRoutes struct {
	gw    string
	iface string
}

// ApplyDNS backs up /etc/resolv.conf and overwrites it with the given servers.
// Returns a restore function that writes back the original content.
// If servers is empty, returns a no-op restore.
func ApplyDNS(servers []string) (restore func(), err error) {
	if len(servers) == 0 {
		return func() {}, nil
	}

	orig, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return nil, fmt.Errorf("tun: read /etc/resolv.conf: %w", err)
	}

	var sb strings.Builder
	sb.WriteString("# managed by ghost-vpn — do not edit\n")
	for _, s := range servers {
		sb.WriteString("nameserver ")
		sb.WriteString(s)
		sb.WriteString("\n")
	}
	if err := os.WriteFile("/etc/resolv.conf", []byte(sb.String()), 0644); err != nil {
		return nil, fmt.Errorf("tun: write /etc/resolv.conf: %w", err)
	}

	return func() { _ = os.WriteFile("/etc/resolv.conf", orig, 0644) }, nil
}

// defaultRoute parses `ip route show default` and returns the gateway IP and
// interface name of the current default route.
func defaultRoute() (gw, iface string, err error) {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return "", "", fmt.Errorf("tun: ip route show default: %w", err)
	}
	// typical line: "default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.10 metric 100"
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 5 && fields[0] == "default" && fields[1] == "via" {
			return fields[2], fields[4], nil
		}
	}
	return "", "", fmt.Errorf("tun: no default route found in: %s", strings.TrimSpace(string(out)))
}

// GatewayFromAddress derives the expected TUN gateway (server-side TUN IP) from
// the client's TUN address. Convention: first host in the subnet.
// e.g. "10.7.0.2/24" → "10.7.0.1"
func GatewayFromAddress(addr string) (string, error) {
	_, ipnet, err := net.ParseCIDR(addr)
	if err != nil {
		return "", fmt.Errorf("tun: parse CIDR %s: %w", addr, err)
	}
	gw := make(net.IP, len(ipnet.IP))
	copy(gw, ipnet.IP)
	gw[len(gw)-1]++
	return gw.String(), nil
}

// AnnouncePacket returns an ICMP echo reply from the client's TUN address to
// the server's. The kernel ignores a reply nobody asked for, but the server
// learns from its source address where to send traffic for this client.
func AnnouncePacket(addr string) ([]byte, error) {
	ip, _, err := net.ParseCIDR(addr)
	if err != nil {
		return nil, fmt.Errorf("tun: parse CIDR %s: %w", addr, err)
	}
	gw, err := GatewayFromAddress(addr)
	if err != nil {
		return nil, err
	}
	src, dst := ip.To4(), net.ParseIP(gw).To4()
	if src == nil || dst == nil {
		return nil, fmt.Errorf("tun: %s is not an IPv4 address", addr)
	}
	pkt := []byte{
		0x45, 0, 0, 28, 0, 0, 0x40, 0, 64, 1, 0, 0, // IPv4, 28 bytes, DF, TTL 64, ICMP
		src[0], src[1], src[2], src[3],
		dst[0], dst[1], dst[2], dst[3],
		0, 0, 0xff, 0xff, 0, 0, 0, 0, // echo reply, id 0, seq 0
	}
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(pkt[i])<<8 | uint32(pkt[i+1])
	}
	sum = sum>>16 + sum&0xffff
	sum = ^(sum + sum>>16)
	pkt[10], pkt[11] = byte(sum>>8), byte(sum)
	return pkt, nil
}

// DestinedFor reports whether pkt is an IPv4 packet addressed to ip.
func DestinedFor(pkt []byte, ip net.IP) bool {
	return len(pkt) >= 20 && pkt[0]>>4 == 4 && ip.To4() != nil && net.IP(pkt[16:20]).Equal(ip)
}

// SetupRoutes configures the routing table for a VPN client:
//  1. Saves the current default gateway.
//  2. Adds a host route for serverIP via the original gateway (so the VPN
//     connection itself doesn't loop through the tunnel).
//  3. Replaces the default route to go through the TUN gateway.
func SetupRoutes(serverIP, tunGW string) error {
	gw, iface, err := defaultRoute()
	if err != nil {
		return err
	}
	savedRoutes.gw = gw
	savedRoutes.iface = iface

	// Host route to VPN server via original gateway.
	if out, err := exec.Command("ip", "route", "replace",
		serverIP+"/32", "via", gw, "dev", iface,
	).CombinedOutput(); err != nil {
		return fmt.Errorf("tun: add server host route: %s: %w", strings.TrimSpace(string(out)), err)
	}

	// Replace default route via TUN.
	if out, err := exec.Command("ip", "route", "replace", "default", "via", tunGW).CombinedOutput(); err != nil {
		_ = exec.Command("ip", "route", "del", serverIP+"/32").Run()
		return fmt.Errorf("tun: replace default route: %s: %w", strings.TrimSpace(string(out)), err)
	}

	return nil
}

// TeardownRoutes restores the original default route and removes the VPN server
// host route. Safe to call multiple times or even when SetupRoutes was not called.
func TeardownRoutes(serverIP string) {
	if savedRoutes.gw == "" {
		return
	}
	_ = exec.Command("ip", "route", "replace", "default",
		"via", savedRoutes.gw, "dev", savedRoutes.iface,
	).Run()
	_ = exec.Command("ip", "route", "del", serverIP+"/32").Run()
}

const killSwitchChain = "GHOST_KILL_SWITCH"

// EnableKillSwitch creates an iptables chain that drops all OUTPUT traffic
// except: packets to serverIP (so the VPN connection itself survives),
// packets out the TUN interface, and loopback.
func EnableKillSwitch(tunIface, serverIP string) error {
	// Create or flush the chain.
	_ = exec.Command("iptables", "-N", killSwitchChain).Run()
	_ = exec.Command("iptables", "-F", killSwitchChain).Run()

	rules := [][]string{
		{"-A", killSwitchChain, "-d", serverIP + "/32", "-j", "ACCEPT"},
		{"-A", killSwitchChain, "-o", tunIface, "-j", "ACCEPT"},
		{"-A", killSwitchChain, "-o", "lo", "-j", "ACCEPT"},
		{"-A", killSwitchChain, "-j", "DROP"},
	}
	for _, r := range rules {
		if out, err := exec.Command("iptables", r...).CombinedOutput(); err != nil {
			_ = DisableKillSwitch()
			return fmt.Errorf("tun: iptables %v: %s: %w", r, strings.TrimSpace(string(out)), err)
		}
	}

	// Insert jump at the top of OUTPUT so it takes priority.
	if out, err := exec.Command("iptables", "-I", "OUTPUT", "-j", killSwitchChain).CombinedOutput(); err != nil {
		_ = DisableKillSwitch()
		return fmt.Errorf("tun: iptables -I OUTPUT: %s: %w", strings.TrimSpace(string(out)), err)
	}

	// Also block IPv6 to prevent IPv6 leak.
	if err := BlockIPv6(tunIface); err != nil {
		_ = DisableKillSwitch()
		return err
	}

	return nil
}

// DisableKillSwitch removes the GHOST_KILL_SWITCH iptables chain and the IPv6
// block. Safe to call when the kill switch was never enabled.
func DisableKillSwitch() error {
	// Delete every jump: an earlier run may have left its own.
	for exec.Command("iptables", "-D", "OUTPUT", "-j", killSwitchChain).Run() == nil {
	}
	_ = exec.Command("iptables", "-F", killSwitchChain).Run()
	_ = exec.Command("iptables", "-X", killSwitchChain).Run()
	UnblockIPv6()
	return nil
}

const ipv6BlockChain = "GHOST_IPV6_BLOCK"

// BlockIPv6 drops outgoing IPv6 outside the tunnel, which carries IPv4 only.
func BlockIPv6(tunIface string) error {
	// Without IPv6 in the kernel there is nothing to block.
	if addrs, _ := os.ReadFile("/proc/net/if_inet6"); len(addrs) == 0 {
		return nil
	}
	_ = exec.Command("ip6tables", "-N", ipv6BlockChain).Run()
	_ = exec.Command("ip6tables", "-F", ipv6BlockChain).Run()

	rules := [][]string{
		{"-A", ipv6BlockChain, "-o", tunIface, "-j", "ACCEPT"},
		{"-A", ipv6BlockChain, "-o", "lo", "-j", "ACCEPT"},
		{"-A", ipv6BlockChain, "-j", "DROP"},
	}
	for _, r := range rules {
		if out, err := exec.Command("ip6tables", r...).CombinedOutput(); err != nil {
			UnblockIPv6()
			return fmt.Errorf("tun: ip6tables %v: %s: %w", r, strings.TrimSpace(string(out)), err)
		}
	}
	if out, err := exec.Command("ip6tables", "-I", "OUTPUT", "-j", ipv6BlockChain).CombinedOutput(); err != nil {
		UnblockIPv6()
		return fmt.Errorf("tun: ip6tables -I OUTPUT: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

// UnblockIPv6 removes the rules of BlockIPv6.
func UnblockIPv6() {
	for exec.Command("ip6tables", "-D", "OUTPUT", "-j", ipv6BlockChain).Run() == nil {
	}
	_ = exec.Command("ip6tables", "-F", ipv6BlockChain).Run()
	_ = exec.Command("ip6tables", "-X", ipv6BlockChain).Run()
}
