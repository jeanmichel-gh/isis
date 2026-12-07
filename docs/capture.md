# Wire capture

Build the helper with `docker build --target capture --build-context
datalink-socket=../datalink-socket --build-context bfd4r=../bfd4r -t
isis4r-capture:latest .`.
Run `isis-capture -i eth1` in a container sharing the router network namespace,
with NET_RAW and NET_ADMIN. `-r FILE` reads a classic PCAP, Ethernet or
Linux cooked v1.

JSON lines match RouteScope's capture and packet envelope. Each packet keeps
its complete captured frame, PDU summary from the existing parser, common
header offsets, fixed-header bytes, TLV type/length/value offsets, and padding.
Nested TLV values are decoded as text by existing objects; their inner
subfield byte offsets are not yet expanded. Bad data remains visible with
errors. A PCAP of another link type is refused with an error line.

The filter's first test is `ether[14:2] = 0xfefe and ether[17] = 0x83`: the LLC
SAPs of ISO's network layer, `FE` (RFC 1142 7.5.1), and IS-IS's
protocol discriminator, `0x83`, after the LLC control octet. It is
libpcap's `isis` test without its first part, that the 802.3 length
field is at most 1500. A hello is padded to the link's MTU less the
three LLC octets (RFC 1142 8.2.3 c and 8.4.1; isisd's `hello_padding`,
FRR's `isis hello padding`). On a link whose MTU is above 1500 the
length field holds more than 1500, which reads as an EtherType: on
bfd-lab's 9500 octet links each hello is a 9514 octet frame whose field
holds 9500, `0x251c`. The filter `isis` dropped every such frame, so the
capture showed no hellos there (measured 2026-12-06). The dissector reads
the field as a length whatever its value, and decodes the frame.

## Tagged frames and `any`

Under one VLAN tag or QinQ's two, the LLC header is 4 or 8 octets
further on. libpcap's `vlan` does not move `ether[]`, which counts from
the start of the frame. So the filter on an interface adds
`(vlan and (ether[18:2] = 0xfefe and ether[21] = 0x83 or (vlan and
ether[22:2] = 0xfefe and ether[25] = 0x83)))`.

A tag the kernel took off, as on a VLAN subinterface, already passed
the first test. A tag written in the frame, as a raw socket sends it, did
not, and tcpdump dropped the frame. Both were measured on 2026-12-07,
with tcpdump 4.99.5 and libpcap 1.10.5.

On `-i any`, tcpdump writes Linux cooked v2 (link type 276) unless
asked. The helper asks for v1 (`-y LINUX_SLL`, link type 113), whose
header is 16 octets. The filter there is `link[16:2] = 0xfefe and
link[19] = 0x83`. It kept every IS-IS frame that `not (ip or ip6 or
arp)` kept on `any`, tagged or not.

In the cooked header, the protocol holds the 802.3 length. Or it holds
`0x8100`, followed by the tag tcpdump puts back. The dissector reads
both. A frame sent on a VLAN subinterface shows twice on `any`: untagged
on the subinterface, and tagged on its parent.
