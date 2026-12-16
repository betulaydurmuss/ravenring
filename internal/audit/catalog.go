package audit

import "slices"

// Levels of a finding.
const (
	Info = "info"
	Warn = "warn"
	Bad  = "bad"
)

// Rank orders levels: bad is highest.
func Rank(level string) int {
	switch level {
	case Bad:
		return 2
	case Warn:
		return 1
	}
	return 0
}

// Kind is what a finding is about, so the panel can link to it.
const (
	KindRouter  = "router"
	KindPrefix  = "prefix"
	KindAddress = "address"
	KindMAC     = "mac"
	KindLink    = "link"
)

// Check describes one finding code.
type Check struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	Title string `json:"title"`
	// Why says what the finding means and why it matters.
	Why string `json:"why"`
	// Fix says what to do about it.
	Fix string `json:"fix"`
}

// Checks lists every finding code, worst first.
var Checks = []Check{
	{"rogue-router", Bad, "Router not in the policy",
		"A host sent router advertisements although the policy does not list it. Hosts that accept them may send their traffic through it, take addresses from its prefixes or use its DNS servers.",
		"Find the port the MAC address is on. If the router is legitimate, add it to the policy; if not, enable RA guard on the switch."},
	{"router-spoof", Bad, "Router impersonated",
		"An advertisement used the address of a known router but came from another link-layer address. Someone is pretending to be that router.",
		"Find the port the foreign MAC address is on and enable RA guard; check whether the real router is still answering."},
	{"router-kill", Bad, "Default route withdrawn by an impostor",
		"An advertisement with a router lifetime of zero, in the name of a known router but not from it, tells every host to stop using that router: a denial of service in one packet.",
		"Enable RA guard so only the router's port may send advertisements."},
	{"ra-flood", Bad, "Router advertisement flood",
		"Many advertisements arrived in a short time, often from random addresses with random prefixes. Hosts that process each one can run out of CPU or fill their address and route tables.",
		"Enable RA guard and rate-limit ICMPv6 on access ports; find the source port from the MAC addresses."},
	{"ra-guard-evasion", Bad, "Advertisement hidden from RA guard",
		"An advertisement arrived fragmented or behind extension headers. RFC 6980 forbids fragmented Neighbor Discovery; the trick is used to slip past switches that only look at the first header (RFC 7113).",
		"Make RA guard drop fragmented ICMPv6 and packets whose upper layer it cannot find in the first fragment."},
	{"rogue-prefix", Bad, "Prefix not in the policy",
		"An advertisement handed out a prefix the policy does not list. Hosts may form addresses in it and send traffic to whoever announced it.",
		"Check which router announced it; add the prefix to the policy or stop the router."},
	{"rogue-dns", Bad, "DNS server or search domain not in the policy",
		"An advertisement handed out a recursive DNS server or a search domain the policy does not list (RFC 8106). Hosts that use it can be sent anywhere.",
		"Check which router announced it; correct the router's RDNSS and DNSSL settings or add them to the policy."},
	{"hop-limit", Bad, "Neighbor Discovery from off the link",
		"A Neighbor Discovery message arrived with an IPv6 hop limit other than 255, so it was routed here or crafted. Hosts must ignore it (RFC 4861), but someone sent it.",
		"Find the sender from its link-layer address; nothing on the link sends such packets."},
	{"not-link-local", Bad, "Router advertisement from a global address",
		"Router advertisements must come from a link-local address (RFC 4861). Hosts drop this one, but its sender is not a working router.",
		"Find the sender from its link-layer address."},
	{"mac-mismatch", Bad, "Link-layer addresses disagree",
		"The source link-layer address option names another MAC than the frame came from. Hosts will send to the MAC in the option, which is how traffic gets redirected.",
		"Compare the two MAC addresses with the switch's address table."},
	{"na-spoof", Bad, "Address claimed by two MACs",
		"A neighbor advertisement claimed an address that another MAC address held a moment earlier. Neighbor caches that accept it send that address's traffic to the new MAC.",
		"Compare both MAC addresses with the switch's address table; consider ND inspection on the switch."},
	{"dad-dos", Bad, "Duplicate address detection answered for others",
		"One MAC address answered the duplicate address detection of several hosts, so none of them can configure an address.",
		"Find the port the MAC address is on."},
	{"high-pref", Warn, "Higher preference than allowed",
		"A router announced a higher default router preference than the policy allows it, and so takes traffic from the routers meant to have it (RFC 4191).",
		"Set the router's preference, or raise the limit in the policy."},
	{"new-router", Warn, "Another router appeared",
		"With no policy, the first router seen is taken as the link's router; this one came later. It may be a backup or a mistake.",
		"Write a policy with ravenring learn and keep the routers that belong."},
	{"policy-drift", Warn, "Advertisement differs from the policy",
		"A listed router announced settings that differ from the policy: managed or other flags, MTU or hop limit.",
		"Correct the router or the policy."},
	{"inconsistent", Warn, "Routers disagree",
		"Two routers on the link announce different values for the same setting. Hosts end up with whichever they heard last (RFC 4861 section 6.2.7).",
		"Configure the routers alike."},
	{"prefix-kill", Warn, "Prefix invalidated",
		"An advertisement set a prefix's valid lifetime to zero, which tells hosts to drop their addresses in it at once. It is how a renumbering ends, or an attack on addressing.",
		"If no renumbering is under way, find the router that sent it."},
	{"bad-lifetimes", Warn, "Preferred lifetime above valid lifetime",
		"A prefix's preferred lifetime is longer than its valid lifetime; hosts ignore the prefix (RFC 4862).",
		"Correct the router's prefix lifetimes."},
	{"bad-mtu", Warn, "MTU below the IPv6 minimum",
		"An advertisement set a link MTU below 1280 bytes, which IPv6 does not allow. Hosts ignore it or break.",
		"Correct the router's MTU."},
	{"dad-collision", Warn, "Duplicate address",
		"A host tried to use an address another MAC address already answers for.",
		"Find both hosts; one of them has a static address it should not."},
	{"na-router", Warn, "Router flag from a non-router",
		"A neighbor advertisement set the router flag although its sender never advertised itself as a router.",
		"Check the sender; with forwarding enabled by mistake it may attract traffic."},
	{"redirect", Warn, "Redirect from a non-router",
		"A redirect came from an address that never advertised itself as a router. Hosts must ignore it, but redirects are a known way to steer traffic.",
		"Find the sender from its link-layer address."},
	{"malformed", Warn, "Malformed Neighbor Discovery",
		"A message had a bad checksum, a non-zero code or options that do not parse.",
		"Find the sender; fuzzers and broken stacks send these."},
	{"router-leaving", Info, "Router stopped being a default router",
		"A router announced a lifetime of zero: it is shutting down or stepping back, and hosts stop sending through it.",
		"Nothing, if it was planned."},
	{"rs-storm", Info, "Many router solicitations",
		"Many hosts or one host asked for routers in a short time: hosts waking up together, a flapping link or a scan.",
		"Look at the sources if it repeats."},
}

// CheckFor returns the description of a code.
func CheckFor(code string) Check {
	i := slices.IndexFunc(Checks, func(c Check) bool { return c.Code == code })
	if i < 0 {
		return Check{Code: code, Level: Info, Title: code}
	}
	return Checks[i]
}
