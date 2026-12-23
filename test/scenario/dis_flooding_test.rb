# frozen_string_literal: true

require_relative "../test_helper"

# A DIS with a point-to-point circuit beside its LAN. A and B are on a
# LAN, and each has a point-to-point circuit to C, all from Ruby on a
# manual clock. A is DIS. C gets A's pseudonode LSP from B too, and sends
# it to A, which must know it for its own: it is in the "set of currently
# generated LSPs" (RFC 1142 7.3.15.1 d), whichever circuit it comes in on.
#
#   A ===== B     A is DIS
#    \     /
#     \   /
#       C
#
# Measured on routescope's pim-lab, 23 December 2026: the DIS purged its
# pseudonode LSP 0.2 s after generating it (7.3.15.1 c), at the start and
# after each refresh, and the routers off the LAN had no route across it.
class TestDisFlooding < Minitest::Test
  IDS = { a: "0000.0000.000a", b: "0000.0000.000b", c: "0000.0000.000c" }.freeze
  STEP = 0.01

  def setup
    TestLogs.heading(name)
    @clock = ISIS::Runtime::ManualClock.new
    @scheduler = ISIS::Runtime::Scheduler.new(@clock, jitter: ISIS::Runtime::Jitter::NONE)
    lan, ac, bc = Array.new(3) { ISIS::Link::SimulatedWire.new }
    @dbs = {}
    @origs = {}
    @lan = circuit(ISIS::LanCircuit, :a, lan, 1, priority: 100)
    @ac = circuit(ISIS::P2pCircuit, :a, ac, 2)
    @circuits = [@lan, @ac, circuit(ISIS::LanCircuit, :b, lan, 3), circuit(ISIS::P2pCircuit, :b, bc, 4),
                 circuit(ISIS::P2pCircuit, :c, ac, 5), circuit(ISIS::P2pCircuit, :c, bc, 6)]
    @origs.each_value(&:start)
    @circuits.each(&:start)
  end

  # One circuit of +who+ on +wire+. A system's circuits share its database
  # and originator, as a Router's do.
  def circuit(klass, who, wire, n, **opts)
    log = ISIS::Runtime::Log.new(clock: @clock, logger: TestLogs.logger(@clock), tracer: TestLogs.tracer(@clock))
    db = @dbs[who] ||= ISIS::Database.new(level: 1, clock: @clock, scheduler: @scheduler, log: log)
    orig = @origs[who] ||= ISIS::Originator.new(system_id: IDS[who], database: db, scheduler: @scheduler, log: log,
                                                minimum_interval: 1)
    klass.new(transport: ISIS::Link::SimulatedTransport.new(wire), scheduler: @scheduler, log: log,
              name: "#{who}-eth#{n}", system_id: IDS[who], snpa: "00:00:00:00:00:0#{n}",
              database: db, originator: orig, hello_interval: 1, hello_multiplier: 3, **opts)
  end

  def run_until(time)
    while @clock.now < time - 1e-9
      @scheduler.advance(STEP)
      @circuits.each(&:poll)
      yield if block_given?
    end
  end

  def pseudonode(who)
    @dbs[who][@lan.pseudonode.lsp_id]
  end

  # No database ever holds it purged, and all three end with the same one.
  def test_the_pseudonode_lsp_stays
    purged = []
    run_until(30) { purged |= IDS.keys.select { |who| pseudonode(who)&.purged? } }
    assert_predicate @lan, :dis?
    assert_equal [], purged
    sequences = IDS.keys.to_h { |who| [who, pseudonode(who)&.sequence] }
    assert_equal [@lan.pseudonode.sequence], sequences.values.uniq, sequences.to_s
  end

  # A copy of it from C: equal to ours, so acknowledged and kept. Once A
  # resigns it is no longer A's, and a copy is purged (7.3.15.1 c).
  def test_a_copy_from_a_point_to_point_neighbour
    run_until(30)
    copy = ISIS::Pdu.factory(ISIS::Octets.new(pseudonode(:a).lsp.encode))
    update = @ac.level(1)
    assert_equal :equal, update.receive_lsp(copy)
    refute_predicate pseudonode(:a), :purged?

    @lan.pseudonode.stop
    assert_equal :purged, update.receive_lsp(copy)
  end
end
