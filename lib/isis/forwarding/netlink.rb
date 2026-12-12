# frozen_string_literal: true

require "socket"
require "ipaddr"

module ISIS
  module Forwarding
    # Linux forwarding adapter: rtnetlink over an AF_NETLINK socket, with
    # the messages packed in Ruby (no native extension, no `ip` binary).
    # Needs root or CAP_NET_ADMIN in the network namespace it runs in.
    #
    # The layouts are linux/netlink.h and linux/rtnetlink.h, in host byte
    # order as netlink is:
    #
    #   nlmsghdr   u32 length, u16 type, u16 flags, u32 sequence, u32 port
    #   rtmsg      u8 family, dst_len, src_len, tos, table, protocol,
    #              scope, type, then u32 flags
    #   rtattr     u16 length, u16 type, value, padded to four octets
    #   rtnexthop  u16 length, u8 flags, u8 hops, s32 ifindex, then
    #              its own attributes, inside RTA_MULTIPATH
    #
    # A route goes in as RTM_NEWROUTE with NLM_F_CREATE | NLM_F_REPLACE, so
    # install and replace are the same message, with protocol RTPROT_ISIS
    # so `ip route show proto isis` lists exactly what this adapter put
    # there. One next hop is RTA_OIF and RTA_GATEWAY; several are
    # RTA_MULTIPATH. A withdrawal is RTM_DELROUTE naming the prefix, table,
    # protocol and priority, which removes every next hop.
    #
    # +priority+ is the kernel's route metric. Give each level its own, the
    # Level 1 one lower: then a prefix both levels reach is in the kernel
    # twice and the kernel uses the Level 1 route. That is RFC 1142
    # 7.2.12's order: a destination in the area "will be reached
    # exclusively by use of level 1 routeing". Neither withdrawal touches
    # the other's.
    #
    # +source+, when given, is the address the host sends from on a route
    # of its family: RTA_PREFSRC, as `ip route add ... src ADDRESS` and
    # FRR's `set src` put it. A router's loopback there makes a ping or a
    # traceroute from it come back, though the IGP carries no link subnet.
    # The kernel refuses a route whose source is not one of the host's own
    # addresses, so it must be on an interface before the first route.
    #
    # Logging: each operation at debug, and a refusal from the kernel at
    # warn with its errno. A refused operation returns false; nothing
    # raises, so a route the kernel will not take does not stop the router.
    class Netlink
      NLMSG_ERROR = 2
      NLMSG_DONE = 3
      RTM_NEWROUTE = 24
      RTM_DELROUTE = 25
      RTM_GETROUTE = 26

      NLM_F_REQUEST = 0x001
      NLM_F_ACK = 0x004
      NLM_F_REPLACE = 0x100
      NLM_F_CREATE = 0x400
      NLM_F_DUMP = 0x300

      RTA_DST = 1
      RTA_OIF = 4
      RTA_GATEWAY = 5
      RTA_PRIORITY = 6
      RTA_PREFSRC = 7
      RTA_MULTIPATH = 9
      RTA_TABLE = 15
      # MPLS, from linux/rtnetlink.h, lwtunnel.h and mpls_iptunnel.h (printed
      # by a C program on the lab VM, kernel 7.0, 2026-11-16).
      RTA_VIA = 18
      RTA_NEWDST = 19
      RTA_ENCAP_TYPE = 21
      RTA_ENCAP = 22
      NLA_F_NESTED = 0x8000
      LWTUNNEL_ENCAP_MPLS = 1
      MPLS_IPTUNNEL_DST = 1
      # SRv6 endpoints, from linux/lwtunnel.h and seg6_local.h
      # (docs/design/srv6.md, "Measured in the kernel").
      LWTUNNEL_ENCAP_SEG6_LOCAL = 7
      SEG6_LOCAL_ACTION = 1
      SEG6_LOCAL_TABLE = 3
      SEG6_LOCAL_NH6 = 5
      SEG6_LOCAL_OIF = 7
      # The kernel's action numbers, which are not RFC 8986's codepoints:
      # End.X is 2 here and 5 in the registry, End.DT6 7 and 18.
      SEG6_LOCAL_ACTIONS = { "End" => 1, "End.X" => 2, "End.DT6" => 7 }.freeze
      # The nested flavors attribute and its members, and the NEXT-CSID
      # operation's bit, 1 << SEG6_LOCAL_FLV_OP_NEXT_CSID (4), from
      # linux/seg6_local.h; lblen and nflen are one octet each.
      SEG6_LOCAL_FLAVORS = 11
      SEG6_LOCAL_FLV_OPERATION = 1
      SEG6_LOCAL_FLV_LCBLOCK_BITS = 2
      SEG6_LOCAL_FLV_LCNODE_FN_BITS = 3
      SEG6_LOCAL_FLV_NEXT_CSID = 1 << 4
      # SRv6 encapsulation, linux/lwtunnel.h and seg6_iptunnel.h: the
      # SEG6_IPTUNNEL_SRH attribute, a u32 mode then an SRH (seg6.h); the
      # modes encap 1 and encap.red 3.
      LWTUNNEL_ENCAP_SEG6 = 5
      SEG6_IPTUNNEL_SRH = 1
      SEG6_MODES = { "encap" => 1, "encap.red" => 3 }.freeze
      RTN_LOCAL = 2
      AF_MPLS = 28
      # RFC 3032 section 2.1: "A value of 3 represents the Implicit NULL
      # Label", a label never sent: the stack is popped instead.
      IMPLICIT_NULL = 3

      RTPROT_KERNEL = 2
      RTPROT_BOOT = 3
      RTPROT_STATIC = 4
      RTPROT_ISIS = 187
      RT_TABLE_MAIN = 254
      RT_SCOPE_UNIVERSE = 0
      RT_SCOPE_LINK = 253
      RT_SCOPE_NOWHERE = 255
      RTN_UNICAST = 1

      FAMILIES = { ipv4: Socket::AF_INET, ipv6: Socket::AF_INET6, mpls: AF_MPLS }.freeze

      attr_reader :table, :protocol, :priority, :errors

      # A TI-LFA backup route sits this far above its route's priority, so
      # the kernel takes it only when the route is gone or its link is
      # down (with ignore_routes_with_linkdown): past both levels' own.
      BACKUP_OFFSET = 100

      def backup_priority = @priority + BACKUP_OFFSET

      # +interfaces+ maps a circuit name to its interface where the two
      # differ; otherwise the circuit's name is its interface. +socket+ is
      # for a test; by default one is opened on first use.
      def initialize(log:, priority: 20, table: RT_TABLE_MAIN, protocol: RTPROT_ISIS, interfaces: {}, socket: nil,
                     source: nil)
        @log = log
        @source = source && IPAddr.new(source)
        @priority = priority
        @table = table
        @protocol = protocol
        @interfaces = interfaces
        @socket = socket
        @sequence = 0
        @errors = 0
      end

      def apply(operation)
        return apply_label(operation) if operation.is_a?(LabelOperation)
        return apply_backup(operation) if operation.is_a?(BackupOperation)
        return apply_sid(operation) if operation.is_a?(SidOperation)
        return apply_local(operation) if operation.is_a?(LocalOperation)

        route = operation.route
        message =
          if operation.kind == :withdraw
            delete_message(route.family, route.prefix)
          else
            hops = next_hops(route, operation.labels || {})
            if hops.empty?
              @log.warn("route #{route} not installed: no next hop has an #{route.family} address")
              return false
            end
            new_message(route.family, route.prefix, hops)
          end
        @log.debug("netlink #{operation}, priority #{@priority}")
        request(message, operation.to_s)
      end

      # One label route in or out (segment routing, Spf::Labels). Its next
      # hops go by their IPv4 address, else their IPv6 one; a label with no
      # next hop pops and looks the packet up again, through lo. A pop
      # toward a next hop is a label route with no new label.
      # A backup route: one next hop, pushing its labels, at the backup
      # priority.
      def apply_backup(operation)
        message =
          if operation.kind == :withdraw
            delete_message(operation.family, operation.prefix, priority: backup_priority)
          elsif operation.sids
            a = operation.adjacency
            seg6_message(operation.prefix, operation.sids, ifindex(@interfaces.fetch(a.circuit, a.circuit)),
                         priority: backup_priority)
          else
            a = operation.adjacency
            gateway = a.next_hop(operation.family)
            unless gateway
              @log.warn("#{operation} not installed: the next hop has no #{operation.family} address")
              return false
            end
            hop = [ifindex(@interfaces.fetch(a.circuit, a.circuit)), gateway, operation.labels]
            new_message(operation.family, operation.prefix, [hop], priority: backup_priority)
          end
        @log.debug("netlink #{operation}, priority #{backup_priority}")
        request(message, operation.to_s)
      end

      # One of this system's SRv6 SIDs in or out (Spf::Srv6's own SIDs): a
      # seg6local route at this adapter's priority, a /128, or for a uN or
      # a uA its locator or its locator and function, with the NEXT-CSID
      # flavor. End and End.DT6 sit on the SRv6 dummy, +operation.device+;
      # an End.X on its adjacency's interface, to the neighbour's IPv6
      # address, its link-local one.
      def apply_sid(operation)
        own = operation.sid
        prefix = own.prefix
        message =
          if operation.kind == :withdraw
            delete_message(:ipv6, prefix)
          elsif own.kind == :end_x
            nh6 = own.adjacency.address6
            unless nh6
              @log.warn("#{operation} not installed: the neighbour has no IPv6 address")
              return false
            end
            oif = ifindex(@interfaces.fetch(own.adjacency.circuit, own.adjacency.circuit))
            seg6local_message(own.sid, own.behavior, oif, nh6: nh6, length: own.length || 128, flavor: own.flavor)
          else
            seg6local_message(own.sid, own.behavior, ifindex(operation.device), length: own.length || 128,
                                                                                 flavor: own.flavor)
          end
        @log.debug("netlink #{operation}, priority #{@priority}")
        request(message, operation.to_s)
      end

      # One of this system's addresses as a local route in the main table,
      # in or out (Srv6Table).
      def apply_local(operation)
        prefix = "#{operation.address}/128"
        message = operation.kind == :withdraw ? delete_message(:ipv6, prefix) : local_message(operation.address, ifindex("lo"))
        @log.debug("netlink #{operation}, priority #{@priority}")
        request(message, operation.to_s)
      end

      def apply_label(operation)
        entry = operation.entry
        message =
          if operation.kind == :withdraw
            label_delete_message(entry.label)
          else
            hops = entry.hops.filter_map do |a, out|
              via = a.address ? [:ipv4, a.address] : (a.address6 && [:ipv6, a.address6])
              [ifindex(@interfaces.fetch(a.circuit, a.circuit)), *via, out == IMPLICIT_NULL ? nil : out] if via
            end
            hops = [[ifindex("lo"), nil, nil, nil]] if entry.hops.empty?
            if hops.empty?
              @log.warn("label #{entry.label} not installed: no next hop has an address")
              return false
            end
            label_message(entry.label, hops)
          end
        @log.debug("netlink #{operation}")
        request(message, operation.to_s)
      end

      # Remove every route of this adapter's protocol, table and priority,
      # as a start with no stale entries from an earlier run needs.
      # Returns how many it removed. Label routes are flush_labels's.
      def flush
        mine = dump.select do |r|
          r[:family] != :mpls && r[:protocol] == @protocol && r[:table] == @table &&
            [@priority, backup_priority].include?(r[:priority])
        end
        mine.count do |r|
          request(delete_message(r[:family], r[:prefix], priority: r[:priority]), "flush #{r[:prefix]}")
        end
      end

      # Remove every label route of this adapter's protocol. Returns how
      # many it removed.
      def flush_labels
        dump.select { |r| r[:family] == :mpls && r[:protocol] == @protocol }.count do |r|
          request(label_delete_message(r[:label]), "flush label #{r[:label]}")
        end
      end

      # Every IPv4 and IPv6 route in the kernel, as { family:, prefix:,
      # table:, protocol:, scope:, type:, priority: }, for Redistribution
      # to choose from. Label routes are left out.
      def routes
        dump.reject { |r| r[:family] == :mpls }
      end

      def close
        @socket&.close
        @socket = nil
      end

      # Messages, packed without a socket so a test can read them.

      # RTM_NEWROUTE for +prefix+ through +hops+, [ifindex, gateway] each,
      # or [ifindex, gateway, label] to push a label on the way out:
      # RTA_ENCAP_TYPE LWTUNNEL_ENCAP_MPLS and a nested RTA_ENCAP holding
      # MPLS_IPTUNNEL_DST, as `ip route add ... encap mpls LABEL` sends it.
      # In a multipath route each next hop carries its own.
      def new_message(family, prefix, hops, priority: @priority)
        addr, len = split(prefix)
        attrs = attr(RTA_TABLE, [@table].pack("L")) + attr(RTA_DST, addr.hton) +
                attr(RTA_PRIORITY, [priority].pack("L")) + prefsrc(family)
        if hops.size == 1
          ifindex, gateway, label = hops.first
          attrs += attr(RTA_OIF, [ifindex].pack("l")) + attr(RTA_GATEWAY, IPAddr.new(gateway).hton) + encap(label)
        else
          attrs += attr(RTA_MULTIPATH, hops.map { |i, g, l| nexthop(i, g, l) }.join)
        end
        header(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
               rtmsg(family, len, RT_SCOPE_UNIVERSE, RTN_UNICAST) + attrs)
      end

      # RTM_NEWROUTE for an SRv6 SID, +sid+/128 with RTA_ENCAP_TYPE
      # LWTUNNEL_ENCAP_SEG6_LOCAL and a nested RTA_ENCAP: SEG6_LOCAL_ACTION
      # the kernel's number for +behavior+; for End.X, SEG6_LOCAL_NH6 +nh6+
      # and SEG6_LOCAL_OIF; for End.DT6, SEG6_LOCAL_TABLE main. Then
      # RTA_OIF +ifindex+. The layout is iproute2 6.19's for `ip -6 route
      # add SID/128 encap seg6local action End dev sr0 proto 187 metric
      # 21`, and for End.X with `nh6 NH oif IF dev IF`, and End.DT6 with
      # `table 254`, captured with strace in a network namespace on Linux
      # 7.0 (2026-11-28), with RTA_TABLE first as every message here has it.
      #
      # With +flavor+, { lblen:, nflen: }, the NEXT-CSID flavor after the
      # rest: SEG6_LOCAL_FLAVORS, nested, holding the operation's bit as a
      # u32, then lblen and nflen as a u8 each, the layout of iproute2
      # 6.19's `... flavors next-csid lblen 32 nflen 16` for End, and with
      # `nh6 NH oif IF` before it for End.X, captured with strace on Linux
      # 7.0 (2026-12-01). The behaviour goes by its base: End with
      # NEXT-CSID is End to the kernel. +length+ is the prefix's.
      def seg6local_message(sid, behavior, ifindex, nh6: nil, priority: @priority, length: 128, flavor: nil)
        base = ISIS::Srv6::BY_NAME[behavior]&.base || behavior
        action = SEG6_LOCAL_ACTIONS.fetch(base) { raise ArgumentError, "no seg6local action for #{behavior}" }
        local = attr(SEG6_LOCAL_ACTION, [action].pack("L"))
        local += attr(SEG6_LOCAL_TABLE, [RT_TABLE_MAIN].pack("L")) if base == "End.DT6"
        local += attr(SEG6_LOCAL_NH6, IPAddr.new(nh6).hton) + attr(SEG6_LOCAL_OIF, [ifindex].pack("l")) if nh6
        if flavor
          local += attr(SEG6_LOCAL_FLAVORS | NLA_F_NESTED,
                        attr(SEG6_LOCAL_FLV_OPERATION, [SEG6_LOCAL_FLV_NEXT_CSID].pack("L")) +
                        attr(SEG6_LOCAL_FLV_LCBLOCK_BITS, [flavor[:lblen]].pack("C")) +
                        attr(SEG6_LOCAL_FLV_LCNODE_FN_BITS, [flavor[:nflen]].pack("C")))
        end
        attrs = attr(RTA_TABLE, [@table].pack("L")) + attr(RTA_DST, IPAddr.new(sid).hton) +
                attr(RTA_ENCAP | NLA_F_NESTED, local) + attr(RTA_ENCAP_TYPE, [LWTUNNEL_ENCAP_SEG6_LOCAL].pack("S")) +
                attr(RTA_PRIORITY, [priority].pack("L")) + attr(RTA_OIF, [ifindex].pack("l"))
        header(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
               rtmsg(:ipv6, length, RT_SCOPE_UNIVERSE, RTN_UNICAST) + attrs)
      end

      # RTM_NEWROUTE for +prefix+ through an SRv6 encapsulation of +sids+,
      # in visiting order, in +mode+, out of +ifindex+: RTA_ENCAP_TYPE
      # LWTUNNEL_ENCAP_SEG6 and a nested RTA_ENCAP holding
      # SEG6_IPTUNNEL_SRH, the mode as a u32 and then the SRH: next header
      # 0, Hdr Ext Len 2 per SID, type 4, Segments Left and Last Entry the
      # SIDs less one, no flags, tag 0, then the SIDs last first (RFC 8754
      # section 2). With encap.red the kernel leaves the first SID out of
      # the SRH itself. No gateway: the kernel routes the packet by its
      # first SID, whatever the route says (measured, step 5). The layout
      # is iproute2 6.19's for `ip -6 route add P encap seg6 mode encap.red
      # segs A,B dev D proto 187 metric 121`, captured with strace on Linux
      # 7.0 (2026-11-28), with RTA_TABLE first.
      def seg6_message(prefix, sids, ifindex, mode: "encap.red", priority: backup_priority)
        addr, len = split(prefix)
        n = sids.size
        srh = [0, 2 * n, 4, n - 1, n - 1, 0, 0].pack("C6n") + sids.reverse.map { IPAddr.new(_1).hton }.join
        encap = attr(SEG6_IPTUNNEL_SRH, [SEG6_MODES.fetch(mode)].pack("L") + srh)
        attrs = attr(RTA_TABLE, [@table].pack("L")) + attr(RTA_DST, addr.hton) + attr(RTA_ENCAP | NLA_F_NESTED, encap) +
                attr(RTA_ENCAP_TYPE, [LWTUNNEL_ENCAP_SEG6].pack("S")) + attr(RTA_PRIORITY, [priority].pack("L")) +
                prefsrc(:ipv6) + attr(RTA_OIF, [ifindex].pack("l"))
        header(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
               rtmsg(:ipv6, len, RT_SCOPE_UNIVERSE, RTN_UNICAST) + attrs)
      end

      # RTM_NEWROUTE for +address+/128 as a local route in this adapter's
      # table, on +ifindex+ (lo), as iproute2 6.19 sends `ip -6 route add
      # local A/128 dev lo table main proto 187 metric 21`: rtmsg type
      # RTN_LOCAL, scope universe; RTA_DST, RTA_PRIORITY, RTA_OIF. Captured
      # with strace on Linux 7.0, 2026-11-28, with RTA_TABLE first.
      def local_message(address, ifindex)
        attrs = attr(RTA_TABLE, [@table].pack("L")) + attr(RTA_DST, IPAddr.new(address).hton) +
                attr(RTA_PRIORITY, [@priority].pack("L")) + attr(RTA_OIF, [ifindex].pack("l"))
        header(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
               rtmsg(:ipv6, 128, RT_SCOPE_UNIVERSE, RTN_LOCAL) + attrs)
      end

      # RTM_DELROUTE for +prefix+. Scope RT_SCOPE_NOWHERE and type zero
      # match any, as `ip route del` sends.
      def delete_message(family, prefix, priority: @priority)
        addr, len = split(prefix)
        attrs = attr(RTA_TABLE, [@table].pack("L")) + attr(RTA_DST, addr.hton) +
                attr(RTA_PRIORITY, [priority].pack("L"))
        header(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, rtmsg(family, len, RT_SCOPE_NOWHERE, 0) + attrs)
      end

      # RTM_NEWROUTE for an MPLS label: rtmsg AF_MPLS with a 20 bit
      # destination, RTA_DST the label, then for each next hop [ifindex,
      # family, address, out-label]: RTA_NEWDST the label it leaves with,
      # none for a pop; RTA_VIA the family as a u16 and the address; and
      # the interface. A next hop with no address pops and looks up again,
      # RTA_OIF alone. The layout is iproute2 6.19's for `ip -M route add
      # L as M via inet A dev D proto 187`, captured with strace in a
      # network namespace: no RTA_TABLE and no RTA_PRIORITY.
      def label_message(label, hops)
        attrs = attr(RTA_DST, stack(label))
        if hops.size == 1
          attrs += label_hop(*hops.first)
        else
          attrs += attr(RTA_MULTIPATH, hops.map do |ifindex, family, address, out|
            body = label_hop(nil, family, address, out)
            [8 + body.bytesize, 0, 0, ifindex].pack("SCCl").b + body
          end.join)
        end
        header(RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
               rtmsg(:mpls, 20, RT_SCOPE_UNIVERSE, RTN_UNICAST) + attrs)
      end

      # RTM_DELROUTE for an MPLS label, as `ip -M route del L proto 187`.
      def label_delete_message(label)
        header(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK,
               rtmsg(:mpls, 20, RT_SCOPE_UNIVERSE, RTN_UNICAST) + attr(RTA_DST, stack(label)))
      end

      def dump_message
        header(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, rtmsg(:any, 0, 0, 0))
      end

      private

      # [ifindex, gateway, label] for each adjacency with an address in the
      # route's family, in the route's order. +labels+ maps [circuit,
      # neighbor] to the label to push, implicit null pushing none.
      def next_hops(route, labels = {})
        route.adjacencies.filter_map do |a|
          gateway = a.next_hop(route.family)
          next unless gateway

          label = labels[[a.circuit, a.neighbor.b]]
          [ifindex(@interfaces.fetch(a.circuit, a.circuit)), gateway, label == IMPLICIT_NULL ? nil : label]
        end.uniq
      end

      # One label stack entry, RFC 3032 section 2.1 (Mpls::LabelStack): the
      # label, Exp 0, the bottom-of-stack bit (one label here), and a TTL of
      # 0, which the kernel fills in.
      # The labels as a stack, top first, S on the last (Mpls::LabelStack):
      # one label, or a list.
      def stack(labels)
        Mpls::LabelStack.new(*Array(labels)).encode
      end

      # The push of +labels+, one or a list, or nothing.
      def encap(labels)
        return "".b if labels.nil? || (labels.is_a?(Array) && labels.empty?)

        attr(RTA_ENCAP | NLA_F_NESTED, attr(MPLS_IPTUNNEL_DST, stack(labels))) +
          attr(RTA_ENCAP_TYPE, [LWTUNNEL_ENCAP_MPLS].pack("S"))
      end

      def label_hop(ifindex, family, address, out)
        a = out.nil? ? "".b : attr(RTA_NEWDST, stack(out))
        a += attr(RTA_VIA, [FAMILIES.fetch(family)].pack("S") + IPAddr.new(address).hton) if family
        a += attr(RTA_OIF, [ifindex].pack("l")) if ifindex
        a
      end

      def ifindex(name)
        Integer(File.read("/sys/class/net/#{name}/ifindex"))
      end

      def split(prefix)
        addr = IPAddr.new(prefix)
        [addr, addr.prefix]
      end

      def header(type, flags, body)
        @sequence += 1
        [16 + body.bytesize, type, flags, @sequence, 0].pack("LSSLL").b + body
      end

      def rtmsg(family, dst_len, scope, type)
        f = family == :any ? 0 : FAMILIES.fetch(family)
        [f, dst_len, 0, 0, @table < 256 ? @table : 0, @protocol, scope, type, 0].pack("C8L").b
      end

      # RTA_PREFSRC for a route of +family+, when +source+ is of that family.
      def prefsrc(family)
        return "".b unless @source && (family == :ipv6) == @source.ipv6?

        attr(RTA_PREFSRC, @source.hton)
      end

      def attr(type, value)
        value = value.b
        a = [4 + value.bytesize, type].pack("SS").b + value
        a + ("\0".b * (-a.bytesize % 4))
      end

      def nexthop(ifindex, gateway, label = nil)
        gw = attr(RTA_GATEWAY, IPAddr.new(gateway).hton) + encap(label)
        [8 + gw.bytesize, 0, 0, ifindex].pack("SCCl").b + gw
      end

      def socket
        @socket ||= Socket.new(Socket::AF_NETLINK, Socket::SOCK_RAW, 0).tap do |s|
          s.bind([Socket::AF_NETLINK, 0, 0, 0].pack("SSLL"))
        end
      end

      # Send +message+ and read the kernel's acknowledgement.
      def request(message, what)
        sequence = message.unpack1("@8L")
        socket.send(message, 0)
        loop do
          replies(socket.recv(65_536)) do |type, seq, body|
            next unless seq == sequence && type == NLMSG_ERROR

            code = body.unpack1("l")
            return true if code.zero?

            @errors += 1
            name = SystemCallError.new(nil, -code).class.name.sub("Errno::", "")
            @log.warn("netlink #{what} refused by the kernel: #{name} (#{-code})")
            return false
          end
        end
      end

      # The routes in the kernel, each as a hash.
      def dump
        message = dump_message
        sequence = message.unpack1("@8L")
        socket.send(message, 0)
        routes = []
        loop do
          replies(socket.recv(65_536)) do |type, seq, body|
            next unless seq == sequence
            return routes if type == NLMSG_DONE
            next unless type == RTM_NEWROUTE

            routes << parse_route(body)
          end
        end
      end

      def replies(data)
        until data.bytesize < 16
          len, type, _flags, seq = data.unpack("LSSL")
          break if len < 16

          yield type, seq, data.byteslice(16, len - 16)
          data = data.byteslice((len + 3) & ~3..) || "".b
        end
      end

      def parse_route(body)
        family, dst_len, _, _, table, protocol, scope, type = body.unpack("C8")
        attrs = {}
        rest = body.byteslice(12..)
        while rest.bytesize >= 4
          len, kind = rest.unpack("SS")
          break if len < 4

          attrs[kind] = rest.byteslice(4, len - 4)
          rest = rest.byteslice((len + 3) & ~3..) || "".b
        end
        table = attrs[RTA_TABLE].unpack1("L") if attrs[RTA_TABLE]
        if family == AF_MPLS
          return { family: :mpls, label: attrs[RTA_DST] && (attrs[RTA_DST].unpack1("N") >> 12), table: table,
                   protocol: protocol, scope: scope, type: type, priority: nil }
        end
        fam = family == Socket::AF_INET6 ? :ipv6 : :ipv4
        dst = attrs[RTA_DST] || ("\0".b * (fam == :ipv6 ? 16 : 4))
        { family: fam, prefix: "#{IPAddr.new_ntoh(dst)}/#{dst_len}", table: table, protocol: protocol,
          scope: scope, type: type, priority: attrs[RTA_PRIORITY]&.unpack1("L") }
      end
    end
  end
end
