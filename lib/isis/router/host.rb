# frozen_string_literal: true

require "ipaddr"

module ISIS
  class Router
    # The Linux host a Router runs on: a raw socket per interface through
    # datalink-socket, its MAC from sysfs, its IPv6 link-local addresses
    # from /proc/net/if_inet6, and netlink for routes. Opening a raw
    # socket needs root or CAP_NET_RAW.
    class Host
      def initialize(log:, sysfs: "/sys/class/net", if_inet6: "/proc/net/if_inet6", proc_mpls: "/proc/sys/net/mpls",
                     proc_net: "/proc/sys/net")
        @log = log
        @proc_mpls = proc_mpls
        @proc_net = proc_net
        @sysfs = sysfs
        @if_inet6 = if_inet6
        @sockets = []
        @source = nil
      end

      def link(name)
        socket = Datalink::Socket.new(name, recv_timeout: 0.01).open
        @sockets << socket
        { transport: Link::SocketTransport.new(socket), snpa: mac(name), link_local: link_local(name), mtu: mtu(name) }
      end

      # Level 1 at priority 21 and Level 2 at 22, so a prefix both reach
      # goes by Level 1 (RFC 1142 7.2.12).
      def forwarding(level, interfaces: {}, source: nil)
        Forwarding::Netlink.new(log: @log, priority: 20 + level, interfaces: interfaces, source: source)
      end

      # Make the host take TI-LFA's backup routes when a link loses carrier:
      # ignore_routes_with_linkdown for IPv4 and IPv6, on all, default and
      # each of +interfaces+, so a route whose link is down is passed over
      # and the backup at a worse priority taken, with no daemon in the
      # way. Measured on Linux 7.0 (routescope docs/design/ti-lfa.md, "What
      # exists"): IPv6 needed all three. Returns nil, or why not.
      def ti_lfa(interfaces)
        %w[ipv4 ipv6].each do |family|
          (%w[all default] + interfaces).each do |name|
            path = File.join(@proc_net, family, "conf", name, "ignore_routes_with_linkdown")
            File.write(path, "1\n") if File.exist?(path)
          end
        end
        nil
      rescue SystemCallError => e
        "ignore_routes_with_linkdown: #{e.message}"
      end

      # Make the host take label routes for +interfaces+: MPLS input on each
      # (net.mpls.conf.IF.input), and a check that net.mpls.platform_labels
      # reaches +highest+. Returns nil when it can, else why not. The
      # mpls_router module and the platform label table are the host's to
      # set: a container cannot load a module, and the size is a choice.
      def mpls(interfaces, highest:)
        table = File.join(@proc_mpls, "platform_labels")
        return "#{table} is missing: is the mpls_router module loaded?" unless File.exist?(table)

        size = Integer(File.read(table).strip)
        return "net.mpls.platform_labels is #{size}, and labels go up to #{highest}" if size <= highest

        interfaces.each do |name|
          path = File.join(@proc_mpls, "conf", name, "input")
          File.write(path, "1\n") if File.exist?(path)
        end
        nil
      rescue SystemCallError => e
        "the MPLS settings cannot be written: #{e.message}"
      end

      # Make the host take this system's SRv6 SIDs: the dummy +device+ the
      # End and End.DT6 SIDs sit on must exist and be up, since a seg6local
      # SID on lo is never hit (docs/design/srv6.md, "Measured in the
      # kernel"). isisd does not make it; the lab does, as FRR's labs do
      # (the design's decision 4). seg6_enabled is not needed (measured).
      # Returns nil when it can, else why not.
      def srv6(device)
        dir = File.join(@sysfs, device)
        return "the SRv6 interface #{device} does not exist; make it with `ip link add #{device} type dummy`" unless File.directory?(dir)

        flags = Integer(File.read(File.join(dir, "flags")).strip)
        return "the SRv6 interface #{device} is down" if flags.nobits?(0x1) # IFF_UP

        nil
      rescue SystemCallError, ArgumentError => e
        "the SRv6 interface #{device} cannot be read: #{e.message}"
      end

      # What an interface with bfd: true asks bfdd4r through. bfd4r is
      # required here, so a router without BFD never loads it.
      def bfd_client
        require "bfd/client"
        BFD::Client.new("isisd")
      end

      # The kernel's link events, which tell a circuit its link lost
      # carrier (Link::Carrier). One for the host, made on first use.
      def carrier
        @carrier ||= Link::Carrier.new(log: @log)
      end

      def route_source
        @source ||= Forwarding::Netlink.new(log: @log)
      end

      def close
        @sockets.each(&:close)
        @sockets.clear
        @source&.close
        @source = nil
        @carrier&.close
        @carrier = nil
      end

      def mac(name) = File.read(File.join(@sysfs, name, "address")).strip

      # The interface's MTU from sysfs, or nil when sysfs has none.
      def mtu(name)
        Integer(File.read(File.join(@sysfs, name, "mtu")).strip)
      rescue Errno::ENOENT
        nil
      end

      # The host's global IPv6 addresses, on any interface: scope 0 in
      # if_inet6.
      def addresses6
        return [] unless File.exist?(@if_inet6)

        File.foreach(@if_inet6).filter_map do |line|
          hex, _, _, scope, = line.split
          IPAddr.new_ntoh([hex].pack("H*")).to_s if scope == "00"
        end.uniq
      end

      # The interface's link-local addresses: scope 0x20 in if_inet6.
      def link_local(name)
        return [] unless File.exist?(@if_inet6)

        File.foreach(@if_inet6).filter_map do |line|
          hex, _, _, scope, _, dev = line.split
          IPAddr.new_ntoh([hex].pack("H*")).to_s if dev == name && scope == "20"
        end
      end
    end
  end
end
