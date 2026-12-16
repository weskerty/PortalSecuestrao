#!/bin/sh
S="${PS_SSID:-WiFi Gratis😻CheAgana.com}"
R="${PS_RADIO:-radio0}"
N="${PS_NET:-192.168.2}"
K="${PS_KBPS:-128}"
T="${PS_TIME:-1h}"
D="${PS_DOM:-whatsapp.net whatsapp.com}"
G="${PS_RNG:-3.33.221.48 3.33.252.61 15.197.206.217 15.197.210.208}"
U="${PS_URL:-https://raw.githubusercontent.com/weskerty/PortalSecuestrao/main/public}"
W=/www-ps
F=/etc/nftables.d/50-ps.nft
C=/etc/sysctl.d/90-ps.conf

FR() {
	/etc/init.d/network reload
	sleep 8
	/etc/init.d/firewall restart
	/etc/init.d/dnsmasq restart
	/etc/init.d/uhttpd restart
	echo LISTO
}

if [ "$1" = rm ]; then
	for X in network.gst wireless.ps_w dhcp.gst dhcp.ps_s firewall.ps_z firewall.ps_fw firewall.ps_r1 firewall.ps_r2 uhttpd.ps uhttpd.main.listen_http uhttpd.main.listen_https; do uci -q delete $X; done
	uci add_list uhttpd.main.listen_http=0.0.0.0:80
	uci add_list uhttpd.main.listen_https=0.0.0.0:443
	uci commit
	rm -rf $W $F $C
	sed -i "\#^$W/\$#d;\#^$F\$#d;\#^$C\$#d" /etc/sysupgrade.conf
	(trap '' HUP; FR >/tmp/ps.log 2>&1) &
	echo "Portal quitado, reiniciando servicios"
	exit 0
fi

dnsmasq --version | grep -q nftset || { echo "Falta dnsmasq-full"; exit 1; }

mkdir -p $W/cgi-bin /etc/nftables.d /etc/sysctl.d
for X in index.default.html ios.html explicacion.html font.woff2 wallpaper.avif saludo.avif abrazo.avif; do
	[ -f $W/$X ] || wget -qO $W/$X "$U/$X" || echo "Error descarga $X"
done
[ -f $W/index.html ] || cp $W/index.default.html $W/index.html
sed -i "s#'/auth'#'/cgi-bin/auth'#" $W/index.html

cat > $W/cgi-bin/auth <<'X'
#!/bin/sh
M=$(awk -v i="$REMOTE_ADDR" '$1==i&&$3=="0x2"&&$6=="ps0"{print $4}' /proc/net/arp)
printf 'Content-Type: application/json\r\nCache-Control: no-store\r\n\r\n'
if [ -n "$M" ]; then
nft delete element inet fw4 ps_m "{ $M }" 2>/dev/null
nft add element inet fw4 ps_m "{ $M }" && echo '{"ok":true}' && exit 0
fi
echo '{"ok":false,"err":"No consigo identificar tu dispositivo, reintenta"}'
X
cat > $W/cgi-bin/r <<'X'
#!/bin/sh
M=$(awk -v i="$REMOTE_ADDR" '$1==i&&$3=="0x2"&&$6=="ps0"{print $4}' /proc/net/arp)
if [ -n "$M" ] && nft get element inet fw4 ps_m "{ $M }" >/dev/null 2>&1; then
case "$REQUEST_URI" in
*generate_204*|*gen_204*) printf 'Status: 204 No Content\r\n\r\n';;
*connecttest.txt*) printf 'Content-Type: text/plain\r\n\r\nMicrosoft Connect Test';;
*ncsi.txt*) printf 'Content-Type: text/plain\r\n\r\nMicrosoft NCSI';;
*) printf 'Content-Type: text/html\r\n\r\n<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>';;
esac
exit 0
fi
printf 'Status: 302 Found\r\nLocation: http://@N@.1/\r\nCache-Control: no-store\r\n\r\n'
X
sed -i "s/@N@/$N/" $W/cgi-bin/r
chmod 755 $W/cgi-bin/auth $W/cgi-bin/r

cat > $F <<X
set ps_a4 {
	type ipv4_addr
	flags interval
	auto-merge
	elements = { $(echo $G | sed 's/ /, /g') }
}
set ps_m {
	type ether_addr
	flags timeout
	timeout $T
}
set ps_u {
	type ipv4_addr
	size 512
	flags dynamic,timeout
	timeout 1m
}
set ps_d {
	type ipv4_addr
	size 512
	flags dynamic,timeout
	timeout 1m
}
chain ps_n {
	type nat hook prerouting priority dstnat - 5; policy accept;
	iifname "ps0" meta l4proto { tcp, udp } th dport 53 redirect to :53
	iifname "ps0" tcp dport 80 redirect to :80
}
chain ps_f {
	type filter hook forward priority filter - 5; policy accept;
	iifname "ps0" meta nfproto ipv6 drop
	oifname "ps0" ct state new reject
	iifname "ps0" ether saddr != @ps_m reject
	iifname "ps0" ip daddr != @ps_a4 reject
	iifname "ps0" update @ps_u { ip saddr limit rate over $K kbytes/second burst $K kbytes } drop
	oifname "ps0" update @ps_d { ip daddr limit rate over $K kbytes/second burst $K kbytes } drop
}
X

echo 'net.ipv4.ip_nonlocal_bind=1' > $C
sysctl -p $C >/dev/null

uci -q delete network.gst
uci set network.gst=interface
uci set network.gst.proto=static
uci set network.gst.ipaddr=$N.1
uci set network.gst.netmask=255.255.255.0

uci -q delete wireless.ps_w
uci set wireless.ps_w=wifi-iface
uci set wireless.ps_w.device=$R
uci set wireless.ps_w.mode=ap
uci set wireless.ps_w.network=gst
uci set wireless.ps_w.ifname=ps0
uci set wireless.ps_w.ssid="$S"
uci set wireless.ps_w.encryption=none
uci set wireless.ps_w.isolate=1

uci -q delete dhcp.gst
uci set dhcp.gst=dhcp
uci set dhcp.gst.interface=gst
uci set dhcp.gst.start=10
uci set dhcp.gst.limit=200
uci set dhcp.gst.leasetime=2h
uci -q delete dhcp.ps_s
uci set dhcp.ps_s=ipset
uci add_list dhcp.ps_s.name=ps_a4
for X in $D; do uci add_list dhcp.ps_s.domain=$X; done

uci -q delete firewall.ps_z
uci set firewall.ps_z=zone
uci set firewall.ps_z.name=gst
uci set firewall.ps_z.network=gst
uci set firewall.ps_z.input=REJECT
uci set firewall.ps_z.output=ACCEPT
uci set firewall.ps_z.forward=REJECT
uci -q delete firewall.ps_fw
uci set firewall.ps_fw=forwarding
uci set firewall.ps_fw.src=gst
uci set firewall.ps_fw.dest=wan
uci -q delete firewall.ps_r1
uci set firewall.ps_r1=rule
uci set firewall.ps_r1.name=PS_DHCP
uci set firewall.ps_r1.src=gst
uci set firewall.ps_r1.proto=udp
uci set firewall.ps_r1.dest_port=67
uci set firewall.ps_r1.target=ACCEPT
uci -q delete firewall.ps_r2
uci set firewall.ps_r2=rule
uci set firewall.ps_r2.name=PS_Portal
uci set firewall.ps_r2.src=gst
uci set firewall.ps_r2.proto='tcp udp'
uci set firewall.ps_r2.dest_ip=$N.1
uci set firewall.ps_r2.dest_port='53 80'
uci set firewall.ps_r2.target=ACCEPT

L=$(uci -q get network.lan.ipaddr | cut -d/ -f1)
uci -q delete uhttpd.main.listen_http
uci -q delete uhttpd.main.listen_https
uci add_list uhttpd.main.listen_http=${L:-192.168.1.1}:80
uci add_list uhttpd.main.listen_https=${L:-192.168.1.1}:443
uci -q delete uhttpd.ps
uci set uhttpd.ps=uhttpd
uci add_list uhttpd.ps.listen_http=$N.1:80
uci set uhttpd.ps.home=$W
uci set uhttpd.ps.cgi_prefix=/cgi-bin
uci set uhttpd.ps.error_page=/cgi-bin/r
uci set uhttpd.ps.no_dirlists=1
uci set uhttpd.ps.max_requests=10
uci set uhttpd.ps.script_timeout=10
uci commit

for X in $W/ $F $C; do grep -qxF "$X" /etc/sysupgrade.conf || echo "$X" >> /etc/sysupgrade.conf; done

(trap '' HUP; FR >/tmp/ps.log 2>&1) &
echo "Portal instalado, reiniciando servicios. Revisar /tmp/ps.log en 30s"
