# frozen_string_literal: true

require "ipaddr"

module ISIS
  module Spf
    # TI-LFA over SRv6 for one level's IPv6 routes (docs/design/srv6.md,
    # "TI-LFA over SRv6"; RFC 9855 section 7.2): the same computation as
    # Backups, TiLfa's P, Q and segments on the same graph, with each
    # segment an SRv6 SID from the run's Spf::Srv6 table:
    #
    # * [:node, X] is X's End SID, and [:adj, X, Y] X's End.X SID to Y, of
    #   algorithm 0. Section 7.2: Adjacency SIDs "are typically globally
    #   routed", so there is "no need for preceding an Adjacency SID with a
    #   Prefix-SID". So a node's End SID followed by another SID of the
    #   same node is left out: P's before P's End.X, Q's before Q's
    #   End.DT6.
    # * The list ends in Q's End.DT6 SID. The kernel drops a packet whose
    #   last SID is an End with an IPv6 packet inside, and takes no USD
    #   flavor (the design's "Measured in the kernel"), so Q decapsulates
    #   and looks the inner packet up in its main table. A Q that sends no
    #   End.DT6, FRR today, leaves the route unprotected, :no_decap_sid.
    #   Where Q is the destination's own node, its main table finds its
    #   own addresses through the local routes isisd puts there
    #   (Forwarding::Srv6Table), as measured in step 5.
    # * The kernel routes the encapsulated packet by its first SID and
    #   nothing else: the backup route's gateway and device are not used
    #   (measured in step 5). So this system's own route to the first SID
    #   must avoid the failure. Where it does not, the list starts with the
    #   first hop's End SID, when the route to that avoids it; else the
    #   route is unprotected, :first_sid_through_failure.
    #
    # The list is as deep as Srv6::Local::MSDS's H.Encaps, 127, the
    # kernel's. Only IPv6 routes are given here; IPv4 routes keep their
    # MPLS backup (Backups) when segment_routing is set.
    #
    # With +algorithm+ K and +definition+, its winning FAD, the backups of
    # K's locator routes, on K's graph as Backups has it, with the SIDs of
    # K's locators and K's End.X SIDs only: RFC 9350 section 14.2, "LFA
    # paths MUST only use SRv6 SIDs advertised specifically for the given
    # Flex-Algorithm" (docs/design/srv6.md, "Flex-algo locators"). The
    # routes given are K's, so the first SID's route, which must avoid
    # the failure, is K's locator route too.
    class Srv6Backups < Backups
      # +srv6+ is the run's Spf::Srv6; the rest as Backups takes it, with
      # no labels.
      def initialize(srv6:, **rest)
        super(labels: nil, **rest)
        @srv6 = srv6
        @decap = {}
        @segments = {}
      end

      def data_plane = :srv6

      # The kernel's mode for these backups: H.Encaps.Red (RFC 8986
      # section 5.2), the first SID in the outer header and the rest in the
      # SRH, as the design's decision 3 has it.
      def self.mode = "encap.red"

      private

      def build_graph
        node_sids = {}
        adj_sids = {}
        @srv6.nodes.each do |id, node|
          next if node.ignored

          node.locators.select { _1.algorithm == @algorithm }.each do |loc|
            loc.end_sids.each do |s|
              segment(s)
              case ISIS::Srv6.behavior(s.behavior)&.base
              when "End" then node_sids[id] ||= s.sid
              when "End.DT6" then @decap[id] ||= s.sid
              end
            end
          end
          node.end_x_sids.each do |s|
            next unless s.algorithm.to_i == @algorithm && ISIS::Srv6.behavior(s.behavior)&.base == "End.X"

            segment(s)
            adj_sids[[id, node_id(s.neighbor)]] ||= s.sid
          end
        end
        super.with_sids(node_sids: node_sids, adj_sids: adj_sids)
      end

      def max_depth = ISIS::Srv6::Local::MSDS.fetch(44)

      # A SID as NextCsid reads it: its behaviour and SID Structure.
      def segment(s)
        @segments[s.sid] ||= NextCsid::Segment.new(sid: s.sid, behavior: s.behavior, structure: s.structure)
      end

      # "0000.0000.0002.00" as a 7 octet node ID.
      def node_id(text)
        (Pdu.dotted_octets(text[0, 14]) + [text[15, 2].to_i(16)].pack("C")).b
      end

      # The repair as SIDs, or why not.
      def encode(graph, route, repair)
        adj = first_adjacency(repair.first_hop) or return Unprotected.new(:no_path, repair.failure)
        list = repair.segments.map do |s|
          s[:node] ? [s[:node], graph.node_sids[s[:node]]] : [s[:adj].first, graph.adj_sids[s[:adj]]]
        end
        return Unprotected.new(:no_sid, repair.failure) if list.any? { _2.nil? }

        decap = @decap[repair.q] or return Unprotected.new(:no_decap_sid, repair.failure)
        list << [repair.q, decap]
        # A node's End SID followed by another SID of the same node says
        # nothing the next one does not: that one is routed by the same
        # locator (section 7.2). So P's End SID goes before P's End.X SID,
        # and Q's before Q's End.DT6.
        sids = list.each_with_index.reject { |(owner, _), i| repair.segments[i]&.key?(:node) && list[i + 1]&.first == owner }
                   .map { |(_, sid), _| sid }
        unless avoids?(sids.first, repair.failure)
          hop = graph.node_sids[repair.first_hop]
          return Unprotected.new(:first_sid_through_failure, repair.failure) unless hop && avoids?(hop, repair.failure)

          sids.unshift(hop)
        end
        # Compressed by RFC 9800 6.2 where the SIDs are NEXT-CSID (step
        # 9b): the list the packet carries is the containers, and the SIDs
        # each holds are kept, for show.ti_lfa, when any holds more than
        # one.
        containers = NextCsid.compress(sids.map { @segments[_1] || NextCsid::Segment.new(sid: _1) })
        return Unprotected.new(:too_deep, repair.failure) if containers.size > max_depth

        packed = containers.any? { _1.segments.size > 1 }
        Backup.new(adj, nil, repair, nil, containers.map(&:sid), packed ? containers.map(&:segments) : nil)
      end

      # Whether this system's route to +sid+, the longest match among its
      # IPv6 routes, has no next hop through what failed.
      def avoids?(sid, failure)
        addr = IPAddr.new(sid)
        route = @all.values.select { |r| r.family == :ipv6 && !r.local? && IPAddr.new(r.prefix).include?(addr) }
                    .max_by { IPAddr.new(_1.prefix).prefix }
        return false unless route

        failed = failure.b.byteslice(0, 6)
        route.adjacencies.none? { _1.neighbor.b == failed }
      end
    end
  end
end
