# frozen_string_literal: true

require "ipaddr"

module ISIS
  module Srv6
    # One locator of this system (RFC 9352 section 5: "a covering prefix
    # for all SIDs provisioned on that node that have the matching
    # topology/algorithm"), with its SID structure (RFC 8986 section 3.1:
    # LOC:FUNCT:ARG, the locator being the block and the node).
    #
    # With +usid+, its End and End.X SIDs have RFC 9800's NEXT-CSID flavor
    # (docs/design/srv6.md, "Step 9's design"): a uN, End with NEXT-CSID,
    # matched on the locator, and a uA, End.X with NEXT-CSID, matched on
    # its node and function, each with the SID Structure that says so
    # (9800 section 6.1: "The AL is equal to 128-LBL-LNL-FL"). End.DT6
    # keeps no flavor.
    class Locator
      attr_reader :name, :prefix, :length, :algorithm, :block, :node, :function, :argument, :usid

      # The SID kinds, :end, :end_x and :decap, and their behaviours.
      BEHAVIORS = { end: "End", end_x: "End.X", decap: "End.DT6" }.freeze

      def initialize(name:, prefix:, algorithm:, block:, node:, function:, argument:, usid: false)
        @usid = usid ? true : false
        @name = name
        @prefix = prefix
        @length = Integer(prefix.split("/").last)
        @algorithm = algorithm
        @block = block
        @node = node
        @function = function
        @argument = argument
      end

      # The SID with function +function+ and a zero argument, as
      # "fc00:0:1:2::".
      def sid(function)
        raise Error, "locator #{@name}: function #{function} does not fit in #{@function} bits" if function >= 1 << @function

        base = IPAddr.new(@prefix)
        IPAddr.new(base.to_i | (function << (128 - @length - @function)), Socket::AF_INET6).to_s
      end

      # The SID Structure sub-sub-TLV, as a sub-TLV list keys it, of a SID
      # of +kind+: the locator's, but for a uN, no function, and for a uN
      # and a uA, the argument the rest of the 128 bits.
      def structure(kind = :decap)
        s = { block: @block, node: @node, function: @function, argument: @argument }
        if next_csid?(kind)
          s[:function] = 0 if kind == :end
          s[:argument] = 128 - s[:block] - s[:node] - s[:function]
        end
        { sid_structure: s }
      end

      # Whether a SID of +kind+ has the NEXT-CSID flavor.
      def next_csid?(kind) = @usid && kind != :decap

      # The behaviour of a SID of +kind+, by its registry name.
      def behavior(kind) = next_csid?(kind) ? "#{BEHAVIORS.fetch(kind)} with NEXT-CSID" : BEHAVIORS.fetch(kind)

      # The kernel's flavor of a SID of +kind+, { lblen:, nflen: }, or nil:
      # nflen the CSID's length, the node for a uN, node and function for a
      # uA, measured (docs/design/srv6.md, "Step 9, measured").
      def flavor(kind)
        return nil unless next_csid?(kind)

        { lblen: @block, nflen: kind == :end ? @node : @node + @function }
      end

      # The length of the prefix a SID of +kind+ is installed as: the
      # locator for a uN, its function too for a uA, 128 otherwise (RFC
      # 9800 5.3: "a FIB entry that matches only the Locator and Function
      # parts of the SID").
      def sid_length(kind)
        return 128 unless next_csid?(kind)

        kind == :end ? @block + @node : @block + @node + @function
      end

      def covers?(prefix)
        IPAddr.new(@prefix).include?(IPAddr.new(prefix.to_s))
      end

      def overlaps?(other)
        covers?(other.prefix) || other.covers?(@prefix)
      end

      def to_hash
        h = { name: @name, prefix: @prefix, algorithm: @algorithm,
              structure: { block: @block, node: @node, function: @function, argument: @argument } }
        @usid ? h.merge(usid: true) : h
      end
    end

    # This system's SRv6 (RFC 9352), as its originators advertise it: its
    # locators, the SRv6 Capabilities sub-TLV, and the SIDs from each
    # locator, End and End.DT6 for the node and an End.X per adjacency.
    # docs/design/srv6.md is the design; nothing here installs a SID. One
    # instance serves both levels, so an adjacency at both levels of a
    # point to point circuit has one End.X SID.
    #
    # Functions, per locator (docs/design/srv6.md, "Origination"): 0 for
    # End, 1 for End.DT6, then 2 upwards for End.X. FRR 10.7.1 gives End.X
    # function 1, so the two are told apart in a capture.
    #
    # End.X functions (docs/design/endx-numbering.md): each point to point
    # link in +links+ has its function reserved when this is built, before
    # any adjacency, the same at every locator: a pinned one (end_x: N)
    # first, then the others in configured order from +first_end_x+. The
    # function belongs to the link, so a flap, a restart or a new
    # neighbour keeps it. A LAN neighbour, or a link not in +links+, takes
    # the lowest function not reserved nor given out, the first time an
    # LSP is built with it Up, and keeps it for as long as this process
    # runs.
    class Local
      # The keys of the configuration's srv6 block, of a locator, and of a
      # locator's structure.
      KEYS = %i[locators interface decap receive_policy].freeze
      LOCATOR_KEYS = %i[name prefix algorithm structure usid].freeze
      # The one structure a uSID locator takes: usid-f3216, the lengths RFC
      # 9800 section 4.1 says an implementation "MUST support".
      USID_STRUCTURE = { block: 32, node: 16, function: 16, argument: 0 }.freeze
      STRUCTURE_KEYS = %i[block node function argument].freeze
      # The dummy device the End and End.DT6 SIDs sit on, FRR's default.
      INTERFACE = "sr0"
      END_FUNCTION = 0
      DECAP_FUNCTION = 1
      FIRST_END_X = 2

      attr_reader :locators, :interface, :decap, :receive_policy, :router_id, :first_end_x, :algorithms

      # +locators+ is a list of Locator. +no_end_x+ lists circuit names
      # whose adjacencies get no End.X SID. +first_end_x+ is the first
      # function an End.X SID takes; the simulator's end_x_change moves it.
      # +algorithms+ are flex_algo's, those a locator may name besides 0.
      # +links+ are the point to point circuits that carry an End.X SID, in
      # configured order, each [name, pin], pin an Integer or nil. +log+
      # hears of a LAN neighbour left with no function.
      def initialize(locators:, router_id:, interface: INTERFACE, decap: true, receive_policy: :rfc, no_end_x: [],
                     first_end_x: FIRST_END_X, algorithms: [], links: [], log: nil)
        raise ArgumentError, "srv6 needs a locator" if locators.empty?

        @algorithms = algorithms
        @locators = locators
        @router_id = router_id
        @interface = interface.to_s
        @decap = decap
        @receive_policy = Validation.policy(receive_policy)
        @no_end_x = no_end_x.map(&:to_s)
        @first_end_x = first_end_x
        @functions = Hash.new { |h, k| h[k] = {} }
        @log = log
        @pinned = links.filter_map { |name, pin| name.to_s if pin }
        @links = self.class.reserve(links, first_end_x)
        self.class.fits(@locators, @links)
        # A link's neighbour now, and the locators its End.X SIDs came
        # from, for #sids.
        @neighbors = {}
        @link_locators = Hash.new { |h, k| h[k] = [] }
        # [circuit, neighbour System ID as text, locator name] left with no
        # function, each warned of once.
        @no_function = {}
      end

      # The point to point links' functions, name => function: each pin
      # first, then the others in order, the lowest from +first+ not
      # taken. Refuses a pin under FIRST_END_X, or two links with one pin.
      def self.reserve(links, first)
        taken = {}
        links.each do |name, pin|
          next unless pin
          raise ArgumentError, "interface #{name}: end_x is #{FIRST_END_X} or more, not #{pin}" if pin < FIRST_END_X
          if (other = taken.key(pin))
            raise ArgumentError, "interfaces #{other} and #{name} both pin End.X function #{pin}"
          end

          taken[name.to_s] = pin
        end
        links.each do |name, pin|
          next if pin

          f = first
          f += 1 while taken.value?(f)
          taken[name.to_s] = f
        end
        links.to_h { |name, _| [name.to_s, taken.fetch(name.to_s)] }
      end

      # Refuses a locator whose function bits cannot hold every reserved
      # function: any locator may come to give End.X SIDs, as policy.srv6
      # withdraws the first of its algorithm.
      def self.fits(locators, links)
        return if links.empty?

        name, f = links.max_by { |_, v| v }
        locators.each do |l|
          next if f < 1 << l.function

          raise ArgumentError, "srv6: locator #{l.name} has #{l.function} function bits, too few for interface " \
                               "#{name}'s End.X function #{f}"
        end
      end

      # The functions reserved for point to point links, name => function.
      def link_functions = @links.dup

      # The LAN neighbours left with no End.X function, as { interface:,
      # neighbor:, locator: }.
      def no_function = @no_function.keys.map { |c, n, l| { interface: c, neighbor: n, locator: l } }

      # The configuration's srv6 block, or nil when there is none:
      #
      #   srv6:
      #     locators:
      #       - name: main
      #         prefix: fc00:0:1::/48
      #         algorithm: 0
      #         structure: { block: 32, node: 16, function: 16, argument: 0 }
      #         usid: false         true: uN and uA (Locator), usid-f3216 only
      #     interface: sr0          the dummy the End and End.DT6 SIDs sit on
      #     decap: true             an End.DT6 SID per locator
      #     receive_policy: rfc     rfc, strict or lenient (Validation)
      #
      # Refused, each by name: an unknown key; srv6 without ipv6; a
      # locator that is not IPv6, whose length is not its block and node,
      # whose structure passes 128 bits (RFC 8986 section 3.1), that
      # overlaps another, or that is one of +ipv6_prefixes+, since the
      # locator goes in TLV 236 already; and an algorithm other than 0 or
      # one of +algorithms+, flex_algo's (docs/design/srv6.md, "Flex-algo
      # locators"). Algorithm 1, strict SPF, is not run here.
      #
      # +router_id+ is TLV 242's, as SegmentRouting reads it: the
      # configuration's, else the first IPv4 /32 among +prefixes+. TLV 242's
      # Router ID stays IPv4 (docs/design/srv6.md, "Wire format").
      #
      # +links+ and +log+ go to #initialize.
      def self.from_config(srv6, ipv6:, router_id:, prefixes:, ipv6_prefixes: [], no_end_x: [], algorithms: [],
                           links: [], log: nil)
        return nil if srv6.nil?

        srv6 = {} if srv6 == true
        raise ArgumentError, "srv6 is a map of #{KEYS.join(', ')}" unless srv6.is_a?(Hash)

        unknown(srv6, KEYS, "srv6")
        raise ArgumentError, "srv6 needs ipv6: true" unless ipv6

        router_id ||= prefixes.map { |p| p[:prefix].to_s }.find { |p| p.end_with?("/32") && !p.include?(":") }&.split("/")&.first
        raise ArgumentError, "srv6 needs a router_id for TLV 242, or an IPv4 /32 among the prefixes" unless router_id

        list = Array(srv6[:locators]).each_with_index.map { |l, i| locator(l, i, algorithms: algorithms) }
        raise ArgumentError, "srv6 needs at least one locator" if list.empty?

        check(list, ipv6_prefixes)
        decap = srv6.fetch(:decap, true)
        raise ArgumentError, "srv6: decap is true or false, not #{decap.inspect}" unless [true, false].include?(decap)

        new(locators: list, router_id: router_id, interface: srv6.fetch(:interface, INTERFACE), decap: decap,
            receive_policy: srv6[:receive_policy] || :rfc, no_end_x: no_end_x, algorithms: algorithms, links: links,
            log: log)
      end

      # Refuses a list of locators two of which overlap or share a name, or
      # one of which is among +ipv6_prefixes+.
      def self.check(list, ipv6_prefixes)
        list.combination(2).each do |a, b|
          raise ArgumentError, "srv6: locators #{a.name} (#{a.prefix}) and #{b.name} (#{b.prefix}) overlap" if a.overlaps?(b)
        end
        names = list.map(&:name)
        raise ArgumentError, "srv6: two locators are named #{names.find { names.count(_1) > 1 }}" if names.uniq.size < names.size

        Array(ipv6_prefixes).each do |p|
          l = list.find { _1.prefix == canonical(p[:prefix]) } or next
          raise ArgumentError, "srv6: locator #{l.name} is also in ipv6_prefixes; the locator goes in TLV 236 already"
        end
      end

      # A locator advertised while running (policy.srv6), +hash+ as the
      # file writes one and checked as the file's are, against the others
      # and +ipv6_prefixes+. Its End and End.DT6 SIDs come with it; it
      # gives End.X SIDs only when it is the first of its algorithm.
      # Answers the Locator.
      def advertise(hash, ipv6_prefixes: [])
        l = self.class.locator(hash, @locators.size, algorithms: @algorithms)
        self.class.check(@locators + [l], ipv6_prefixes)
        self.class.fits([l], @links)
        @locators += [l]
        l
      end

      # The locator named +name+ withdrawn while running (policy.srv6),
      # with its SIDs. The last one stays: srv6 needs a locator. Answers
      # the Locator.
      def withdraw(name)
        l = @locators.find { _1.name == name.to_s } or
          raise ArgumentError, "srv6: no locator #{name}; the locators are #{@locators.map(&:name).join(', ')}"
        raise ArgumentError, "srv6: #{l.name} is the last locator; srv6 needs one, so advertise another first" if @locators.size == 1

        @locators -= [l]
        l
      end

      def self.unknown(hash, keys, where)
        extra = hash.keys.map(&:to_sym) - keys
        return if extra.empty?

        raise ArgumentError, "#{where}: unknown #{extra.size == 1 ? 'key' : 'keys'} #{extra.join(', ')}; " \
                             "the keys are #{keys.join(', ')}"
      end

      def self.canonical(text)
        a = IPAddr.new(text.to_s)
        "#{a}/#{a.prefix}"
      rescue IPAddr::Error
        text.to_s
      end

      def self.locator(l, index, algorithms: [])
        raise ArgumentError, "srv6: a locator is a map of #{LOCATOR_KEYS.join(', ')}" unless l.is_a?(Hash)

        name = (l[:name] || "locator#{index}").to_s
        where = "srv6 locator #{name}"
        unknown(l, LOCATOR_KEYS, where)
        text = l.fetch(:prefix) { raise ArgumentError, "#{where}: a prefix is needed" }.to_s
        a = begin
          IPAddr.new(text)
        rescue IPAddr::Error
          raise ArgumentError, "#{where}: #{text} is not an IPv6 prefix"
        end
        raise ArgumentError, "#{where}: #{text} is not an IPv6 prefix" unless a.ipv6? && text.include?("/")
        raise ArgumentError, "#{where}: #{text} has bits set past /#{a.prefix}" unless IPAddr.new(text.split("/").first).to_i == a.to_i

        algorithm = l.fetch(:algorithm, 0)
        unless algorithm.is_a?(Integer) && (algorithm.zero? || algorithms.include?(algorithm))
          raise ArgumentError, "#{where}: algorithm is 0 or one of flex_algo's" \
                               "#{algorithms.empty? ? ', and flex_algo has none' : " (#{algorithms.join(', ')})"}, " \
                               "not #{algorithm.inspect}"
        end

        s = l.fetch(:structure) { raise ArgumentError, "#{where}: a structure is needed, { block:, node:, function:, argument: }" }
        raise ArgumentError, "#{where}: structure is a map of #{STRUCTURE_KEYS.join(', ')}" unless s.is_a?(Hash)

        unknown(s, STRUCTURE_KEYS, "#{where} structure")
        bits = STRUCTURE_KEYS.to_h do |k|
          v = s.fetch(k, k == :argument ? 0 : nil)
          raise ArgumentError, "#{where}: structure #{k} is a number of bits, 0 to 128, not #{v.inspect}" \
            unless v.is_a?(Integer) && v.between?(0, 128)

          [k, v]
        end
        unless bits[:block] + bits[:node] == a.prefix
          raise ArgumentError, "#{where}: block #{bits[:block]} and node #{bits[:node]} are #{bits[:block] + bits[:node]} bits, " \
                               "the locator /#{a.prefix}"
        end
        raise ArgumentError, "#{where}: function #{bits[:function]} gives no room for a SID" if bits[:function].zero?
        if bits.values.sum > 128
          raise ArgumentError, "#{where}: the structure is #{bits.values.sum} bits, past 128 (RFC 8986 section 3.1)"
        end

        usid = l.fetch(:usid, false)
        raise ArgumentError, "#{where}: usid is true or false, not #{usid.inspect}" unless [true, false].include?(usid)
        if usid && bits != USID_STRUCTURE
          raise ArgumentError, "#{where}: a usid locator's structure is block 32, node 16, function 16, argument 0 " \
                               "(usid-f3216), not #{bits.values.join(', ')}"
        end

        Locator.new(name: name, prefix: "#{a}/#{a.prefix}", algorithm: algorithm, usid: usid, **bits)
      end

      # The SRv6 MSDs isisd sends in TLV 242's Node MSD sub-TLV (RFC 9352
      # section 4, RFC 8491 section 2), the kernel's, measured through
      # netlink and traffic in network namespaces on Linux 7.0, 2026-11-28
      # (docs/design/srv6.md, "The MSDs, measured"): an H.Encaps route took
      # 127 SIDs and refused 128, the most an SRH's one octet Hdr Ext Len
      # can hold; an End SID processed Segments Left 126, the most a
      # 127 SID SRH has; an End.DT6 SID decapsulated with 127 SIDs in the
      # SRH. Max End Pop (42) is not sent: isisd instantiates no PSP or USP
      # flavor, and section 4.2 reads no value as "cannot apply PSP or USP".
      MSDS = { 41 => 126, 44 => 127, 45 => 127 }.freeze

      # TLV 242's SRv6 sub-TLVs: SRv6 Capabilities, O clear, since isisd
      # does not process the O-bit (RFC 9259; out of scope); then the Node
      # MSD with the SRv6 MSDs.
      def capability_subtlvs
        [SubTlv::Srv6Capabilities.new, SubTlv::NodeMsd.new(MSDS.map { |t, v| { type: t, value: v } })]
      end

      # The locator that End.X SIDs of +algorithm+ come from: the first of
      # that algorithm.
      def adjacency_locator(algorithm = 0) = @locators.find { _1.algorithm == algorithm }

      # Whether a locator is of a flex-algo.
      def flex? = @locators.any? { !_1.algorithm.zero? }

      # The locators advertised while this system takes part in
      # +algorithms+: those of algorithm 0, and of a flex-algo only while
      # it takes part (docs/design/srv6.md, "Flex-algo locators"). RFC 9350
      # section 14.2: "a node is provisioned with a (topology, algorithm)
      # specific locator for each of the topology/algorithm pairs supported
      # by that node".
      def advertised(algorithms = [])
        @locators.select { _1.algorithm.zero? || algorithms.include?(_1.algorithm) }
      end

      # TLV 27's entries for this system's own locators (RFC 9352 section
      # 7.1), those #advertised for +algorithms+: metric 0, as FRR 10.7.1
      # sends its own; D clear; the locator's algorithm; then the Prefix
      # Attribute Flags, which 7.1 says "SHOULD be included", none set;
      # then the End SID and, with decap, the End.DT6 SID, each with its
      # SID Structure. A flex-algo locator goes in TLV 27 alone, never in
      # TLV 236 (#locator_prefixes).
      def locator_entries(algorithms = [])
        advertised(algorithms).map do |l|
          subs = [{ prefix_attribute_flags: {} }, end_sid(l, :end, END_FUNCTION)]
          subs << end_sid(l, :decap, DECAP_FUNCTION) if @decap
          Tlv::Srv6Locator::Entry.new(locator: l.prefix, metric: 0, algorithm: l.algorithm, subtlvs: subs)
        end
      end

      # The locators of algorithm 0 for TLV 236, at the same metric. RFC
      # 9352 section 5: locators of algorithms 0 and 1 "SHOULD also be
      # advertised in a Prefix Reachability TLV (236 or 237)". Section 6:
      # "it SHOULD advertise the Prefix Attribute Flags sub-TLV, if used, in
      # both TLVs and use the same flags."
      def locator_prefixes
        @locators.select { _1.algorithm.zero? }.map do |l|
          { prefix: l.prefix, metric: 0, subtlvs: [{ prefix_attribute_flags: {} }] }
        end
      end

      # The End.X SID sub-TLVs for a point to point adjacency, +key+ naming
      # it: behaviour End.X, weight 0, B and P clear (RFC 9352 section 8.1).
      # One of algorithm 0, and one for each of +algorithms+, the
      # flex-algos this system takes part in whose pruning keeps the link,
      # from that algorithm's locator, with the algorithm in the SID
      # (section 8: "the algorithm is specified in the individual SID";
      # RFC 9350 section 14.2: "one END.X SID for every link that has not
      # been pruned from such Flex-Algorithm computation").
      #
      # A link in +links+ takes its reserved function, and P set when it is
      # pinned (RFC 9352 section 8.1: "the SID value remains consistent
      # across router restart and/or interface flap").
      def end_x_sids(circuit, key, algorithms: [])
        name = circuit.to_s
        return [] if @no_end_x.include?(name)

        @neighbors[name] = key if @links.key?(name)
        ([0] + algorithms).filter_map do |a|
          l = adjacency_locator(a) or next
          if @links.key?(name)
            @link_locators[name] |= [l.name]
            f = @links[name]
          else
            f = function(l, [name, key]) or next
          end
          sid = { behavior: l.behavior(:end_x), algorithm: l.algorithm, sid: l.sid(f), subtlvs: [l.structure(:end_x)] }
          sid[:flags] = %w[P] if @pinned.include?(name)
          { end_x_sid: sid }
        end
      end

      # The LAN End.X SID sub-TLVs for a LAN circuit's neighbours, System
      # IDs as octets: one per neighbour and algorithm, as #end_x_sids, in
      # the TLV 22 entry to the DIS (section 8.2).
      # A neighbour with no function left gets none (#function).
      def lan_end_x_sids(circuit, neighbors, algorithms: [])
        return [] if @no_end_x.include?(circuit.to_s)

        ids = neighbors.map { SystemId.from_bytes(_1).to_s }
        @no_function.delete_if { |(c, n, _), _| c == circuit.to_s && !ids.include?(n) }
        ([0] + algorithms).flat_map do |a|
          l = adjacency_locator(a) or next []
          neighbors.filter_map do |n|
            f = function(l, [circuit.to_s, n.b]) or next
            { lan_end_x_sid: { neighbor: SystemId.from_bytes(n).to_s, behavior: l.behavior(:end_x), algorithm: l.algorithm,
                               sid: l.sid(f), subtlvs: [l.structure(:end_x)] } }
          end
        end
      end

      # The SIDs given out, as { sid:, kind:, behavior:, locator:,
      # algorithm:, length:, flavor:, adjacency: }: each locator's End and
      # End.DT6, then each End.X. +length+ is the prefix the SID is
      # installed as, and +flavor+ the kernel's NEXT-CSID lengths or nil
      # (Locator#sid_length and #flavor).
      def sids
        sid = lambda do |l, kind, function, more = {}|
          { sid: l.sid(function), kind: kind, behavior: l.behavior(kind), locator: l.name, algorithm: l.algorithm,
            length: l.sid_length(kind), flavor: l.flavor(kind) }.merge(more)
        end
        node = @locators.flat_map do |l|
          list = [sid.(l, :end, END_FUNCTION)]
          list << sid.(l, :decap, DECAP_FUNCTION) if @decap
          list
        end
        node + @locators.flat_map do |l|
          links = @links.filter_map do |name, f|
            next unless @neighbors.key?(name) && @link_locators[name].include?(l.name)

            [[name, @neighbors[name]], f]
          end
          (links + @functions[l.name].to_a).sort_by(&:last).map { |key, f| sid.(l, :end_x, f, adjacency: key) }
        end
      end

      # A locator entry from the other level, as RFC 9352 section 7.1 and
      # RFC 7794 section 2.1 have it propagated: the metric, the algorithm
      # and the SIDs kept; D set going down, from Level 2 into Level 1
      # (RFC 5305 section 4.1's up/down bit), and kept going up; and Prefix
      # Attribute Flags with R, "Set when the prefix has been leaked from
      # one level to another", the other flags kept ("MUST be preserved
      # when leaked between levels"). Section 7.1: the sub-TLV "MUST be
      # included in the Locator TLV when it is leaked upwards". +entry+ is
      # a Tlv::Srv6Locator::Entry or its hash; +metric+ the route's.
      def self.propagated(entry, down:, metric: nil)
        h = entry.is_a?(Hash) ? entry.dup : entry.to_hash
        h[:metric] = metric if metric
        h[:flags] = (Array(h[:flags]) | (down ? %w[D] : [])) & Tlv::Srv6Locator::Entry::FLAGS
        h.delete(:flags) if h[:flags].empty?
        subs = Array(h[:subtlvs])
        paf = subs.find { _1.key?(:prefix_attribute_flags) }
        flags = paf ? Array(paf[:prefix_attribute_flags][:flags]) : []
        new_paf = { prefix_attribute_flags: (paf ? paf[:prefix_attribute_flags] : {}).merge(flags: SubTlv::PrefixAttributeFlags::FLAGS & (flags | %w[R])) }
        h[:subtlvs] = paf ? subs.map { _1.equal?(paf) ? new_paf : _1 } : [new_paf] + subs
        Tlv::Srv6Locator::Entry.new(**h)
      end

      private

      def end_sid(locator, kind, function)
        { end_sid: { behavior: locator.behavior(kind), sid: locator.sid(function), subtlvs: [locator.structure(kind)] } }
      end

      # The lowest function from +first_end_x+ neither reserved for a link
      # nor given out in +locator+, the same one for a key every time. Nil
      # when none is left: the neighbour gets no SID at +locator+, logged
      # once, and is tried again at the next build.
      def function(locator, key)
        given = @functions[locator.name]
        return given[key] if given.key?(key)

        used = given.values + @links.values
        f = (@first_end_x...(1 << locator.function)).find { !used.include?(_1) }
        circuit, neighbor = key
        missing = [circuit, neighbor.bytesize == 6 ? SystemId.from_bytes(neighbor).to_s : neighbor.to_s, locator.name]
        if f
          @no_function.delete(missing)
          return given[key] = f
        end
        unless @no_function.key?(missing)
          @no_function[missing] = true
          @log&.warn("SRv6: no End.X function left in locator #{locator.name} (#{locator.function} bits) for " \
                     "#{missing[0]}'s neighbour #{missing[1]}; its End.X SID is left out",
                     kind: :srv6, change: :no_function, interface: missing[0], neighbor: missing[1], locator: locator.name)
        end
        nil
      end
    end
  end
end
