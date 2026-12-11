ip neigh
echo '--- ipv6ddns leases ---'
cat /tmp/dhcp.leases /var/lib/misc/dnsmasq.leases /var/lib/dnsmasq/dnsmasq.leases 2>/dev/null
echo '--- ipv6ddns hosts ---'
cat /tmp/hosts/odhcpd 2>/dev/null
echo '--- ipv6ddns kea ---'
cat /var/lib/kea/dhcp4.leases.2 /var/lib/kea/dhcp4.leases.completed /var/lib/kea/dhcp4.leases.1 /var/lib/kea/dhcp4.leases /var/lib/kea/dhcp6.leases.2 /var/lib/kea/dhcp6.leases.completed /var/lib/kea/dhcp6.leases.1 /var/lib/kea/dhcp6.leases /var/lib/kea/kea-leases4.csv.2 /var/lib/kea/kea-leases4.csv.completed /var/lib/kea/kea-leases4.csv.1 /var/lib/kea/kea-leases4.csv /var/lib/kea/kea-leases6.csv.2 /var/lib/kea/kea-leases6.csv.completed /var/lib/kea/kea-leases6.csv.1 /var/lib/kea/kea-leases6.csv 2>/dev/null
echo '--- ipv6ddns links ---'
ip -o link
echo '--- ipv6ddns addresses ---'
ip -o addr
true
