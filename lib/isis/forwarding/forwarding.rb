# frozen_string_literal: true

require "ipaddr"

module ISIS
  # The boundary between the protocol core and a forwarding table. The core
  # computes routes and hands an adapter route operations; it never touches
  # a kernel itself. An adapter answers +apply(operation)+ and returns true
  # when the operation took.
  #
  # Adapters are declared per platform, each stating its dependencies:
  #
  #   Forwarding::Recorder   none; keeps the operations, for tests
  #   Forwarding::Netlink    Linux; rtnetlink over an AF_NETLINK socket
  #                          from Ruby's Socket, with root or CAP_NET_ADMIN
  module Forwarding
    # One route operation. +kind+ is :install, :replace or :withdraw.
    # +route+ is the Spf::Route to install, or for a withdrawal the route
    # being withdrawn. +level+ is the level whose Decision Process asked.
    # +labels+ maps [circuit, neighbor] to the label each next hop pushes
    # (segment routing), or is nil.
    Operation = Struct.new(:kind, :route, :level, :labels, keyword_init: true) do
      def to_s
        "#{kind} #{kind == :withdraw ? route.prefix : route}"
      end
    end

    # One label route operation: +kind+ :install or :withdraw, +entry+ the
    # Spf::Labels::Entry.
    LabelOperation = Struct.new(:kind, :entry, keyword_init: true) do
      def to_s
        hops = entry.hops.map { |a, out| "#{out == 3 ? 'pop' : out} via #{a.circuit}" }.join(", ")
        "#{kind} label #{entry.label} #{entry.op}#{hops.empty? ? '' : " #{hops}"}"
      end
    end

    # One of this system's SRv6 SIDs in or out: +kind+ :install or
    # :withdraw, +sid+ the Spf::Srv6::Own, and +device+ the SRv6 dummy its
    # End and End.DT6 SIDs sit on (docs/design/srv6.md, "Forwarding").
    SidOperation = Struct.new(:kind, :sid, :device, keyword_init: true) do
      def to_s
        # A /128 is named by its SID alone, as before uSID; a uN or a uA by
        # the prefix it is installed as.
        name = sid.flavor ? sid.prefix : sid.sid
        return "withdraw SID #{name} #{sid.behavior}" if kind == :withdraw

        where = sid.adjacency ? "via #{sid.adjacency.address6 || 'no address'} on #{sid.adjacency.circuit}" : "on #{device}"
        flavor = sid.flavor ? " next-csid lblen #{sid.flavor[:lblen]} nflen #{sid.flavor[:nflen]}" : ""
        "#{kind} SID #{name} #{sid.behavior}#{flavor} #{where}"
      end
    end

    # One TI-LFA backup route (Spf::Backups): +kind+ :install, :replace or
    # :withdraw, the +prefix+ and its +family+, and for an install the
    # +adjacency+ it leaves on and the +labels+ it pushes, top first, or
    # for an SRv6 backup (Spf::Srv6Backups) the +sids+ it encapsulates
    # with. An adapter puts it beside the route, at a worse priority, so
    # the kernel takes it only when the route's next hop is gone
    # (docs/ti-lfa.md).
    BackupOperation = Struct.new(:kind, :prefix, :family, :adjacency, :labels, :level, :sids, keyword_init: true) do
      def to_s
        return "withdraw backup #{prefix}" if kind == :withdraw
        return "#{kind} backup #{prefix} via #{adjacency.circuit} encap #{sids.join(',')}" if sids

        "#{kind} backup #{prefix} via #{adjacency.circuit} push #{labels.empty? ? 'nothing' : labels.join('/')}"
      end
    end

    # One local route in or out: +address+, one of this system's own IPv6
    # addresses, as a local route in the main table, so an End.DT6 SID's
    # lookup there delivers to it (Srv6Table).
    LocalOperation = Struct.new(:kind, :address, keyword_init: true) do
      def to_s = "#{kind} local #{address}"
    end

    # The backup operations that take +before+ to +after+, each a prefix
    # => Spf::Backups result map or nil. Only a Backup is a route: ECMP and
    # unprotected have none.
    def self.backup_operations(before, after, level: nil)
      routes = ->(map) { (map || {}).select { |_, b| b.is_a?(Spf::Backups::Backup) } }
      was = routes.(before)
      now = routes.(after)
      (was.keys | now.keys).sort.filter_map do |prefix|
        old = was[prefix]
        new = now[prefix]
        family = prefix.include?(":") ? :ipv6 : :ipv4
        if new.nil?
          BackupOperation.new(kind: :withdraw, prefix: prefix, family: family, level: level)
        elsif old.nil? || old.adjacency != new.adjacency || old.labels != new.labels || old.sids != new.sids
          BackupOperation.new(kind: old ? :replace : :install, prefix: prefix, family: family,
                              adjacency: new.adjacency, labels: new.labels, level: level, sids: new.sids)
        end
      end
    end

    # The operations that take +before+ to +after+, two Decision Process
    # route tables keyed by prefix. A route this system advertises itself
    # has no next hop and is not a forwarding entry, so it counts as
    # absent: local to remote is an install, remote to local a withdrawal.
    #
    # +labels+ is [before, after], each a prefix => { [circuit, neighbor]
    # => label } map or nil: a route whose pushed labels change is replaced.
    def self.operations(before, after, level: nil, labels: [nil, nil])
      was, now = labels.map { |l| l || {} }
      (before.keys | after.keys).sort.filter_map do |prefix|
        old = before[prefix]
        new = after[prefix]
        old = nil if old&.local?
        new = nil if new&.local?
        if old.nil? && new.nil? then nil
        elsif old.nil? then Operation.new(kind: :install, route: new, level: level, labels: now[prefix])
        elsif new.nil? then Operation.new(kind: :withdraw, route: old, level: level)
        elsif old.metric != new.metric || old.adjacencies != new.adjacencies || was[prefix] != now[prefix]
          Operation.new(kind: :replace, route: new, level: level, labels: now[prefix])
        end
      end
    end

    # The label routes of every level, installed through one adapter.
    # Label routes have no metric to order two levels by, so where both
    # levels give a label, Level 1's is installed: the same order as IP
    # routes, RFC 1142 7.2.12. (docs/design/sr-mpls.md, open question 3.)
    # The whole table is compared each time and only what changed is sent.
    class LabelTable
      attr_reader :installed

      def initialize(adapter:, log:)
        @adapter = adapter
        @log = log
        @tables = {}
        @installed = {}
        @adapter.flush_labels if @adapter.respond_to?(:flush_labels)
      end

      # +labels+ is the level's Spf::Labels, or nil for none; +more+ its
      # flex-algos' tables, whose labels algorithm 0's never share
      # (Spf::Labels, +taken+).
      def update(level, labels, more = [])
        @tables[level] = more.map(&:entries).push(labels ? labels.entries : {}).reduce({}, :merge)
        want = {}
        @tables.keys.sort.reverse_each { |l| want.merge!(@tables[l]) }
        (@installed.keys - want.keys).sort.each do |label|
          @adapter.apply(LabelOperation.new(kind: :withdraw, entry: @installed.delete(label)))
        end
        want.keys.sort.each do |label|
          next if @installed[label] == want[label]

          @installed[label] = want[label] if @adapter.apply(LabelOperation.new(kind: :install, entry: want[label]))
        end
      end
    end

    # This system's SRv6 SIDs, of every level, installed through one
    # adapter as seg6local routes (docs/design/srv6.md, "Forwarding"). One
    # Srv6::Local serves both levels, so an End or End.DT6 SID is in both
    # levels' tables, and an End.X SID in each level its adjacency serves:
    # where both have a SID, Level 1's goes in, as LabelTable has it. The
    # whole set is compared each time and only what changed is sent. A SID
    # the kernel refused is tried again on the next run.
    #
    # Logged, as events of kind :srv6: a SID installed or withdrawn at
    # info, and one the adapter did not install at warn, once, when it is
    # first refused: by the kernel, or with no neighbour address for an
    # End.X; the adapter's own line says which.
    #
    # +local+ lists this system's own IPv6 addresses. Each goes in as a
    # local route in the main table, once, at the first update: an
    # End.DT6 SID looks the inner packet up there, which finds no local
    # address of its own (the local table has them), so without it a
    # repair ending at this system, Q the destination's own node, would
    # be dropped here. Measured in step 5 (docs/design/srv6.md, "Step 5's
    # gate").
    class Srv6Table
      attr_reader :installed, :refused, :device, :local

      def initialize(adapter:, log:, device:, local: [])
        @adapter = adapter
        @log = log
        @device = device
        @local = local
        @local_done = local.empty?
        @tables = {}
        @installed = {}
        @refused = {}
      end

      # What a SID is in the kernel: :installed, :refused, or nil.
      def state(sid)
        return :installed if @installed.key?(sid)

        @refused.key?(sid) ? :refused : nil
      end

      # +own+ is the level's Spf::Srv6#own, or nil for none.
      def update(level, own)
        install_local unless @local_done
        @tables[level] = (own || []).to_h { [_1.sid, _1] }
        want = {}
        @tables.keys.sort.reverse_each { |l| want.merge!(@tables[l]) }
        (@installed.keys - want.keys).sort_by { by_address(_1) }.each { withdraw(@installed.delete(_1)) }
        @refused.select! { |sid, _| want.key?(sid) }
        want.keys.sort_by { by_address(_1) }.each do |sid|
          next if @installed[sid] && same?(@installed[sid], want[sid])

          # A route at another prefix length is another route: the old one
          # goes first (a locator made uSID, or no longer).
          withdraw(@installed.delete(sid)) if @installed[sid] && @installed[sid].prefix != want[sid].prefix
          install(want[sid])
        end
      end

      private

      def by_address(sid) = IPAddr.new(sid).to_i

      def install_local
        @local_done = true
        @local.each do |address|
          op = LocalOperation.new(kind: :install, address: address)
          if @adapter.apply(op)
            @log.info("SRv6 #{op}, for End.DT6 to deliver to it", kind: :srv6, address: address, change: :installed)
          else
            @log.warn("SRv6 #{op} refused by the kernel", kind: :srv6, address: address, change: :refused)
          end
        end
      end

      # The same seg6local route: prefix, behaviour, flavor, interface and
      # next hop.
      def same?(a, b)
        key = ->(o) { [o.prefix, o.behavior, o.flavor, o.adjacency&.circuit, o.adjacency&.address6] }
        key.(a) == key.(b)
      end

      def install(own)
        op = SidOperation.new(kind: :install, sid: own, device: @device)
        if @adapter.apply(op)
          @installed[own.sid] = own
          @refused.delete(own.sid)
          @log.info("SRv6 #{op}", kind: :srv6, sid: own.sid, behavior: own.behavior, change: :installed)
        elsif !@refused.key?(own.sid)
          @refused[own.sid] = own
          @log.warn("SRv6 SID #{own.sid} #{own.behavior} not installed; tried again on the next run",
                    kind: :srv6, sid: own.sid, behavior: own.behavior, change: :refused)
        end
      end

      def withdraw(own)
        op = SidOperation.new(kind: :withdraw, sid: own, device: @device)
        @adapter.apply(op)
        @log.info("SRv6 #{op}", kind: :srv6, sid: own.sid, behavior: own.behavior, change: :withdrawn)
      end
    end

    # An adapter that keeps what it was asked to do and installs nothing.
    class Recorder
      attr_reader :operations

      def initialize
        @operations = []
      end

      def apply(operation)
        @operations << operation
        true
      end
    end
  end
end
