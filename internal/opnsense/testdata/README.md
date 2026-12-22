These responses come from an OPNsense 26.7 (amd64, nano image) virtual machine
with no outside network, captured on 2026-12-21. The WAN address was replaced
with 203.0.113.10 and its IPv6 with 2001:db8::. Two test clients sit on OPT1
(10.99.0.0/24): test-client on a dynamic lease and reserved-client on a
reservation at 10.99.0.50. The kea-* files were captured after switching OPT1
from Dnsmasq to Kea; dnsmasq-leases-after-kea.json is Dnsmasq's lease list at
that point, which still lists the leases it gave out before.
