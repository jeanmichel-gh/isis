# frozen_string_literal: true

module ISIS
  module Spf
    # The Decision Process for one level (RFC 1142 7.2): it runs the
    # calculation when its input changes and keeps the routes it found. It
    # computes routes and hands each change to +forwarding+, an adapter
    # (lib/isis/forwarding/), as a route operation: install, replace or
    # withdraw. With no adapter it installs nothing.
    #
    # Its input is clause 7.2.1's: the link state database, and "a signal
    # from the Update Process that a change to a link has occurred". So it
    # listens to the database, and each attached circuit tells it when an
    # adjacency goes Up or Down or the DIS changes. A change runs it after
    # +delay+ seconds on the scheduler, and changes inside that time share
    # one run. Zero, the default, still waits for the current callback to
    # finish, so the LSPs of one flood are counted once.
    #
    # At Level 1 it adds a default route, 0.0.0.0/0, toward the nearest
    # attached Level 2 system (RFC 1142 7.2.9.1; RFC 1195 section 1.3,
    # traffic outside the area "will be forwarded to the nearest level 2
    # router"), unless a prefix of that name is already as near. Not when
    # this system is attached itself: its own Level 1 LSP Number 0 sets
    # the bit, and its nearest Level 2 system is "Self" (7.2.9.2).
    #
    # At Level 2, with +attached_flag+, the Level 1 originator of a system
    # at both levels, it sets that originator's AttachedFlag after each
    # run: true when the routes reach at least one other area, false when
    # they reach none (RFC 1142 7.2.9.2). A change is logged at info. With
    # +leak+, an Spf::Leak, it hands the Level 2 routes to it after each
    # run, for the Level 1 LSP (RFC 5302 section 2). At Level 1, with
    # +summary+, an Spf::Summary, it hands it the Level 1 routes after each
    # run, for the Level 2 LSP (RFC 1195 section 3.2).
    #
    # Each step is a method a test can replace on one object: changed
    # decides when to run, and compute does the calculation.
    #
    # Logging: each route added, changed or removed at info, with the
    # reason that started the run, and each run at info as an event of
    # kind :spf, with up to REASONS_KEPT of its reasons, so a viewer
    # (routescope's Timeline) can see every run and what started it.
    class Decision
      REASONS_KEPT = 20
      attr_reader :system_id, :database, :circuits, :routes, :paths, :runs, :labels
      attr_accessor :max_path_splits, :max_path_metric, :delay, :forwarding, :attached_flag, :leak, :summary
      # A SegmentRouting, or nil: with one, each run also builds the label
      # table (Spf::Labels).
      attr_accessor :segment_routing
      # A Forwarding::LabelTable the label table is installed through, or nil.
      attr_accessor :label_table
      # The interfaces with ti_lfa, name => :link or :node: with any, and
      # segment routing, each run also computes TI-LFA's backups
      # (Spf::Backups).
      attr_accessor :ti_lfa
      # The last run's Spf::Backups, or nil.
      attr_reader :backups
      # With srv6 and ti_lfa, the IPv6 routes' backups over SRv6
      # (Spf::Srv6Backups); the MPLS ones are then the IPv4 routes'.
      attr_reader :srv6_backups
      # This level's Spf::FlexAlgo, or nil: each run selects again, before
      # the routes, so a change of taking part regenerates the LSP.
      attr_accessor :flex_algo
      # With segment routing or srv6, and a flex_algo, each algorithm this
      # system takes part in: its routes (prefix => Route), from its own
      # calculation, and with segment routing its label table
      # (Spf::Labels), installed beside algorithm 0's. The one kind of IP
      # route an algorithm gives is an SRv6 locator of that algorithm
      # (RFC 9350 section 14.2): those go into +routes+, from K's tree, and
      # are installed (docs/design/srv6.md, "Flex-algo locators").
      attr_reader :flex_routes, :flex_labels
      # With ti_lfa too, each such algorithm's Spf::Backups, on its own
      # graph (docs/design/flex-algo.md, "TI-LFA per algorithm"); with
      # srv6, each one's Spf::Srv6Backups for its locator routes, with its
      # SIDs only (RFC 9350 section 14.2).
      attr_reader :flex_backups, :flex_srv6_backups
      # This system's Srv6::Local, or nil: with one, the calculation reads
      # the locators of TLV 27, and each run builds the SRv6 table
      # (Spf::Srv6), kept as +srv6_table+.
      attr_accessor :srv6
      attr_reader :srv6_table
      # A Forwarding::Srv6Table this system's own SIDs are installed
      # through, or nil.
      attr_accessor :srv6_forwarding

      def initialize(system_id:, database:, scheduler:, log:, max_path_splits: MAXIMUM_PATH_SPLITS,
                     max_path_metric: MAX_PATH_METRIC, delay: 0, forwarding: nil,
                     attached_flag: nil, leak: nil, summary: nil, segment_routing: nil)
        @system_id = system_id
        @database = database
        @scheduler = scheduler
        @log = log
        @max_path_splits = max_path_splits
        @max_path_metric = max_path_metric
        @delay = delay
        @forwarding = forwarding
        @attached_flag = attached_flag
        @leak = leak
        @summary = summary
        @segment_routing = segment_routing
        @labels = nil
        @ti_lfa = {}
        @backups = nil
        @srv6_backups = nil
        @flex_algo = nil
        @flex_routes = {}
        @flex_labels = {}
        @flex_backups = {}
        @flex_srv6_backups = {}
        @own_flex_locators = []
        @srv6 = nil
        @srv6_table = nil
        @srv6_forwarding = nil
        @circuits = []
        @routes = {}
        @paths = {}
        @runs = 0
        @pending = nil
        @started = false
        @reasons = []
        database.listen(self)
      end

      def level
        @database.level
      end

      # A circuit whose adjacencies are the first hops. It answers
      # spf_adjacencies, [node ID, metric, Adjacency] for each adjacency Up,
      # and spf_broadcast, [pseudonode ID, metric, Adjacency to the DIS] or
      # nil; and it calls changed when either moves.
      def attach(circuit)
        @circuits << circuit unless @circuits.include?(circuit)
        circuit.decision = self if circuit.respond_to?(:decision=)
        self
      end

      def start
        @started = true
        changed("start")
        self
      end

      def stop
        @pending&.cancel
        @pending = nil
        @started = false
        self
      end

      # The database stored +entry+.
      def stored(entry)
        changed("LSP #{entry.lsp_id_s} #{entry.purged? ? 'purged' : "sequence #{format('0x%08x', entry.sequence)}"}")
      end

      # Something the calculation reads moved: run it after the delay.
      def changed(reason)
        return unless @started

        @reasons << reason
        @pending ||= @scheduler.after(@delay) do
          @pending = nil
          reasons = @reasons
          @reasons = []
          run(reasons)
        end
      end

      # Run now and keep the result. Returns the routes.
      def run(reasons = ["asked"])
        calc = compute
        @runs += 1
        before = @routes
        @paths = calc.paths
        @routes = calc.routes
        add_default(calc.attached) if level == 1 && !calc.self_attached?
        why = reasons.uniq.first(3).join("; ")
        why += "; and #{reasons.uniq.size - 3} more" if reasons.uniq.size > 3
        set_attached(calc.reaches_other_area?, why) if level == 2 && @attached_flag
        @flex_algo&.update(why)
        old_labels = @labels
        old_backups = [@backups, @srv6_backups, *@flex_srv6_backups.values]
        label(calc) if @segment_routing
        flex(why) if (@segment_routing || @srv6) && @flex_algo
        flex_locators(why) if @srv6
        build_srv6(calc) if @srv6
        # No interface protected any more: no backups, so the forwarding
        # withdraws the last run's.
        if @segment_routing && @ti_lfa.any?
          protect
        else
          @backups = nil
        end
        if @srv6 && @ti_lfa.any?
          protect_srv6
          protect_srv6_flex
        else
          @srv6_backups = nil
          @flex_srv6_backups = {}
        end
        @leak.update(@routes) if level == 2 && @leak
        @summary.update(@routes) if level == 1 && @summary
        @log.info("Level #{level} SPF run #{@runs}: #{@paths.size} systems, #{@routes.size} prefixes, " \
                  "after #{why} (RFC 1142 7.2, Annex C.2)",
                  kind: :spf, level: level, run: @runs, systems: @paths.size, prefixes: @routes.size,
                  reasons: reasons.uniq.first(REASONS_KEPT), more: [reasons.uniq.size - REASONS_KEPT, 0].max)
        report(before, @routes, why)
        install(before, @routes, old_labels, old_backups)
        @label_table&.update(level, @labels, @flex_labels.values)
        @srv6_forwarding&.update(level, @srv6_table&.own)
        @routes
      end

      # One calculation over the database and the circuits as they are now.
      def compute
        adjacencies = @circuits.flat_map(&:spf_adjacencies)
        broadcast = @circuits.filter_map(&:spf_broadcast)
        Calculation.new(database: @database, system_id: @system_id, adjacencies: adjacencies, broadcast: broadcast,
                        max_path_splits: @max_path_splits, max_path_metric: @max_path_metric,
                        srv6: @srv6 && Validation.policy(@srv6.receive_policy)).run
      end

      # Algorithm +algorithm+'s calculation, with +definition+ its winning
      # FAD.
      def compute_flex(algorithm, definition)
        adjacencies = @circuits.flat_map(&:spf_adjacencies)
        broadcast = @circuits.filter_map(&:spf_broadcast)
        Calculation.new(database: @database, system_id: @system_id, adjacencies: adjacencies, broadcast: broadcast,
                        max_path_splits: @max_path_splits, max_path_metric: @max_path_metric,
                        algorithm: algorithm, definition: definition, policy: receive_policy,
                        srv6: @srv6 && Validation.policy(@srv6.receive_policy)).run
      end

      private

      DEFAULT = "0.0.0.0/0"

      def receive_policy
        (@segment_routing.receive_policy if @segment_routing.respond_to?(:receive_policy)) ||
          (@srv6.receive_policy if @srv6.respond_to?(:receive_policy)) || :rfc
      end

      # Each algorithm this system takes part in: its routes and its label
      # table, in algorithm order, each table's indexes checked against
      # those before it, algorithm 0's first. A route of an algorithm that
      # changed is logged at info, as kind :flex_algo_route; a new label
      # problem at warn, as for algorithm 0.
      def flex(why)
        before = @flex_routes
        old_labels = @flex_labels
        old_backups = @flex_backups
        @flex_routes = {}
        @flex_labels = {}
        @flex_backups = {}
        taken = (@labels&.indexes || {}).transform_values { [_1, 0] }
        @flex_algo.participating.each do |k|
          calc = compute_flex(k, @flex_algo.statuses[k].winner)
          @flex_routes[k] = calc.routes
          report_flex(k, before[k] || {}, calc.routes, why)
          next unless @segment_routing

          table = Labels.new(own: @segment_routing, database: @database, paths: calc.paths, algorithm: k)
                        .build(calc.routes, [], taken: taken)
          @flex_labels[k] = table
          table.indexes.each { |i, p| taken[i] ||= [p, k] }
          named = table.findings.to_h { [_1.to_s, _1.name] }
          (table.problems - (old_labels[k]&.problems || [])).each do |p|
            text = named[p] ? "#{named[p]}: #{p}" : p
            @log.warn("Level #{level} algorithm #{k} segment routing: #{text}", kind: :sr, level: level, algorithm: k)
          end
          # Its SRv6 locator routes are backed up over SRv6 (protect_srv6_flex).
          protect_flex(k, calc.routes.reject { |_, r| r.locator }, table, old_backups[k]) if @ti_lfa.any?
        end
        # An algorithm no longer taken part in: each of its routes goes.
        (before.keys - @flex_routes.keys).each { report_flex(_1, before[_1], {}, why) }
      end

      # Algorithm +algorithm+'s backups, logged as algorithm 0's are, with
      # the algorithm, when what they protect changes.
      def protect_flex(algorithm, routes, table, old)
        backups = Backups.new(database: @database, system_id: @system_id, routes: routes, labels: table,
                              adjacencies: @circuits.flat_map(&:spf_adjacencies), interfaces: @ti_lfa,
                              clock: @scheduler, algorithm: algorithm,
                              definition: @flex_algo.statuses[algorithm].winner, policy: receive_policy).compute
        @flex_backups[algorithm] = backups
        text = summary_text(backups)
        return if text == summary_text(old)

        @log.info("Level #{level} algorithm #{algorithm} TI-LFA: #{text}, #{backups.trees} trees (RFC 9855 section 8)",
                  kind: :ti_lfa, level: level, algorithm: algorithm, trees: backups.trees)
      end

      def report_flex(algorithm, before, after, why)
        (before.keys | after.keys).sort.each do |prefix|
          old = before[prefix]
          new = after[prefix]
          next if old && new && old.metric == new.metric && old.adjacencies == new.adjacencies

          change = new.nil? ? :removed : (old ? :changed : :added)
          text = new.nil? ? "#{prefix} removed" : "#{new} #{change}"
          @log.info("Level #{level} algorithm #{algorithm} route #{text}, after #{why} (RFC 9350 section 13)",
                    kind: :flex_algo_route, level: level, algorithm: algorithm, prefix: prefix, change: change)
        end
      end

      # Each algorithm's SRv6 locator routes into the IP routes: a locator
      # of algorithm K is installed from K's tree (RFC 9350 section 14.2:
      # "the paths to the locator prefix MUST be calculated using the
      # specified Flex-Algorithm"), in place of any algorithm 0 route to
      # the same prefix. A locator of an algorithm this system does not
      # take part in has no tree here, so no route: "Forwarding entries
      # for locators associated with Flex-Algorithms in which the node is
      # not participating MUST NOT be installed". Then this system's own
      # flex-algo locators, advertised while it takes part, are logged
      # when that changes, as events of kind :srv6.
      def flex_locators(why)
        @flex_routes.each do |k, routes|
          routes.each_value do |r|
            @routes[r.prefix] = r if r.locator && r.locator.algorithm == k
          end
        end
        participating = @flex_algo ? @flex_algo.participating : []
        own = @srv6.advertised(participating).reject { _1.algorithm.zero? }.map { [_1.prefix, _1.algorithm] }
        (own - @own_flex_locators).each do |prefix, k|
          @log.info("Level #{level} SRv6 locator #{prefix} of algorithm #{k} advertised: taking part in #{k}, " \
                    "after #{why} (RFC 9350 section 14.2)",
                    kind: :srv6, level: level, locator: prefix, algorithm: k, change: :advertised)
        end
        (@own_flex_locators - own).each do |prefix, k|
          @log.info("Level #{level} SRv6 locator #{prefix} of algorithm #{k} withdrawn: not taking part in #{k}, " \
                    "after #{why} (RFC 9350 section 14.2)",
                    kind: :srv6, level: level, locator: prefix, algorithm: k, change: :withdrawn)
        end
        @own_flex_locators = own
      end

      # The label table for this run's routes. A problem is logged once,
      # when it first appears, at warn: it is a label not installed. A
      # finding is logged by its name.
      def label(calc)
        before = @labels&.problems || []
        adjacencies = @circuits.flat_map(&:spf_adjacencies).map { |_, _, a| a }
        @labels = Labels.new(own: @segment_routing, database: @database, paths: calc.paths).build(@routes, adjacencies)
        named = @labels.findings.to_h { [_1.to_s, _1.name] }
        (@labels.problems - before).each do |p|
          text = named[p] ? "#{named[p]}: #{p}" : p
          @log.warn("Level #{level} segment routing: #{text}", kind: :sr, level: level)
        end
      end

      # The SRv6 table for this run (Spf::Srv6). Each finding is logged once,
      # when it first appears, at warn with its clause; each locator learned
      # or withdrawn at info; both as events of kind :srv6.
      def build_srv6(calc)
        before = @srv6_table
        adjacencies = @circuits.flat_map(&:spf_adjacencies).map { |_, _, a| a }
        @srv6_table = Srv6.new(local: @srv6, database: @database, paths: calc.paths, routes: @routes,
                               adjacencies: adjacencies, system_id: @system_id).build
        (@srv6_table.findings - (before&.findings || [])).each do |f|
          @log.warn("Level #{level} SRv6: #{f.name}: #{f}", kind: :srv6, level: level, finding: f.name)
        end
        old = locator_set(before)
        new = locator_set(@srv6_table)
        (new - old).each do |id, prefix, algorithm|
          @log.info("Level #{level} SRv6 locator #{prefix} algorithm #{algorithm} of #{id} learned (RFC 9352 section 7.1)",
                    kind: :srv6, level: level, system_id: id, locator: prefix, algorithm: algorithm, change: :added)
        end
        (old - new).each do |id, prefix, algorithm|
          @log.info("Level #{level} SRv6 locator #{prefix} algorithm #{algorithm} of #{id} withdrawn",
                    kind: :srv6, level: level, system_id: id, locator: prefix, algorithm: algorithm, change: :removed)
        end
      end

      # The locators of other systems in +table+, as [System ID, prefix,
      # algorithm].
      def locator_set(table)
        return [] unless table

        mine = Pdu.dotted_octets(@system_id)
        table.nodes.flat_map do |node, n|
          next [] if node.byteslice(0, 6) == mine

          id = SystemId.from_bytes(node.byteslice(0, 6)).to_s
          n.locators.map { [id, _1.prefix, _1.algorithm] }
        end
      end

      # TI-LFA's backups for this run's routes. A reason a destination is
      # left unprotected is logged once, when it first appears.
      def protect
        before = summary_text(@backups)
        routes = @srv6 ? @routes.reject { |_, r| r.family == :ipv6 } : @routes
        @backups = Backups.new(database: @database, system_id: @system_id, routes: routes, labels: @labels,
                               adjacencies: @circuits.flat_map(&:spf_adjacencies), interfaces: @ti_lfa,
                               clock: @scheduler).compute
        text = summary_text(@backups)
        return if text == before

        @log.info("Level #{level} TI-LFA: #{text}, #{@backups.trees} trees (RFC 9855)",
                  kind: :ti_lfa, level: level, trees: @backups.trees)
      end

      # TI-LFA over SRv6 for the IPv6 routes (docs/design/srv6.md, "TI-LFA
      # over SRv6"), logged as the MPLS backups are.
      def protect_srv6
        before = summary_text(@srv6_backups)
        @srv6_backups = Srv6Backups.new(srv6: @srv6_table, database: @database, system_id: @system_id,
                                        routes: @routes.select { |_, r| r.family == :ipv6 && !flex_locator?(r) },
                                        adjacencies: @circuits.flat_map(&:spf_adjacencies), interfaces: @ti_lfa,
                                        clock: @scheduler).compute
        text = summary_text(@srv6_backups)
        return if text == before

        @log.info("Level #{level} TI-LFA over SRv6: #{text}, #{@srv6_backups.trees} trees (RFC 9855 section 7.2)",
                  kind: :ti_lfa, level: level, trees: @srv6_backups.trees, data_plane: :srv6)
      end

      # Whether +route+ is a locator route of a flex-algo, whose backup is
      # that algorithm's.
      def flex_locator?(route) = route.locator && !route.locator.algorithm.zero?

      # TI-LFA over SRv6 per algorithm (docs/design/srv6.md, "Flex-algo
      # locators"): the backups of K's locator routes on K's graph, with
      # K's End, End.X and End.DT6 SIDs only. RFC 9350 section 14.2: "LFA
      # paths to the locator prefix MUST be calculated using such
      # Flex-Algorithm ... LFA paths MUST only use SRv6 SIDs advertised
      # specifically for the given Flex-Algorithm". Logged as algorithm
      # 0's, with the algorithm.
      def protect_srv6_flex
        old = @flex_srv6_backups
        @flex_srv6_backups = {}
        @flex_routes.each do |k, routes|
          locators = routes.select { |_, r| r.locator && r.locator.algorithm == k }
          backups = Srv6Backups.new(srv6: @srv6_table, database: @database, system_id: @system_id, routes: locators,
                                    adjacencies: @circuits.flat_map(&:spf_adjacencies), interfaces: @ti_lfa,
                                    clock: @scheduler, algorithm: k, definition: @flex_algo.statuses[k].winner,
                                    policy: receive_policy).compute
          @flex_srv6_backups[k] = backups
          text = summary_text(backups)
          next if text == summary_text(old[k])

          @log.info("Level #{level} algorithm #{k} TI-LFA over SRv6: #{text}, #{backups.trees} trees " \
                    "(RFC 9855 section 7.2, RFC 9350 section 14.2)",
                    kind: :ti_lfa, level: level, algorithm: k, trees: backups.trees, data_plane: :srv6)
        end
      end

      def summary_text(backups)
        return nil unless backups

        backups.summaries.map do |s|
          left = s.unprotected.map { |k, v| "#{v} #{k}" }
          "#{s.interface} (#{s.mode}) #{s.protected} protected, #{s.ecmp} by ECMP" \
            "#{s.fallback.positive? ? ", #{s.fallback} by the link" : ''}" \
            "#{left.empty? ? '' : ", unprotected #{left.join(', ')}"}"
        end.join("; ")
      end

      def add_default(attached)
        return if attached.nil?

        held = @routes[DEFAULT]
        return if held && held.metric <= attached.distance

        @routes[DEFAULT] = Route.new(DEFAULT, attached.distance, attached.adjacencies)
      end

      def set_attached(reach, why)
        return if @attached_flag.attached == reach

        @log.info("Level 2 routes #{reach ? 'reach' : 'reach no'} other area, AttachedFlag " \
                  "#{reach ? 'set' : 'cleared'} in the Level 1 LSP, after #{why} (RFC 1142 7.2.9.2)",
                  kind: :attached, attached: reach)
        @attached_flag.attached = reach
      end

      # Each route operation, in prefix order, to the adapter.
      # The IP routes, each next hop with the label it pushes when there is
      # a label table.
      # The routes, then TI-LFA's backups beside them, through the adapter.
      def install(before, after, old_labels = nil, old_backups = nil)
        return unless @forwarding

        labels = [old_labels&.out_labels, @labels&.out_labels]
        Forwarding.operations(before, after, level: level, labels: labels).each { |op| @forwarding.apply(op) }
        was = Array(old_backups).compact.map(&:routes).reduce({}, :merge)
        now = [@backups, @srv6_backups, *@flex_srv6_backups.values].compact.map(&:routes).reduce({}, :merge)
        Forwarding.backup_operations(was, now, level: level).each { |op| @forwarding.apply(op) }
      end

      def report(before, after, why)
        (before.keys | after.keys).sort.each do |prefix|
          old = before[prefix]
          new = after[prefix]
          next if old && new && old.metric == new.metric && old.adjacencies == new.adjacencies

          if new.nil?
            @log.info("Level #{level} route #{prefix} removed, after #{why}", kind: :route, level: level,
                                                                              prefix: prefix, change: :removed)
          else
            change = old ? :changed : :added
            @log.info("Level #{level} route #{new} #{change}, after #{why}", kind: :route, level: level,
                                                                             prefix: prefix, change: change)
          end
        end
      end
    end
  end
end
