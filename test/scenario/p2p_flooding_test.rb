# frozen_string_literal: true

require_relative "../test_helper"

# docs/design/lsp-flooding.md, option 2, end to end: three systems in a
# line on point-to-point links, A, B and C, on simulated time. A new
# version of A's LSP is sent on each hop after a 0.1 s hold
# (UpdateProcess::FLOOD_HOLD), not after the timer, so it reaches C within a
# second of A generating it, even when the version before it is still
# awaiting its acknowledgement on every hop.
#
# Before option 2 the second version waited, on each hop, for the
# retransmission timer the first one started: up to 5 s per hop, so up to
# 10 s from A to C. Option 1 alone did not help here, since the timer
# stops only once the first version is acknowledged, and the PSNP timer
# is 2 s.
class TestP2pFlooding < Minitest::Test
  IDS = { a: "0000.0000.000a", b: "0000.0000.000b", c: "0000.0000.000c" }.freeze
  STEP = 0.01

  def setup
    TestLogs.heading(name)
    @clock = ISIS::Runtime::ManualClock.new
    # Exact intervals: the test times its changes between two PSNPs.
    @scheduler = ISIS::Runtime::Scheduler.new(@clock, jitter: ISIS::Runtime::Jitter::NONE)
    ab = ISIS::Link::SimulatedWire.new
    bc = ISIS::Link::SimulatedWire.new
    @dbs = {}
    @origs = {}
    @circuits = [circuit(:a, ab, 1), circuit(:b, ab, 2), circuit(:b, bc, 3), circuit(:c, bc, 4)]
    @origs.each_value(&:start)
    @circuits.each(&:start)
  end

  # One circuit of +who+ on +wire+. B's two share its database and
  # originator, as a Router's do.
  def circuit(who, wire, n)
    log = ISIS::Runtime::Log.new(clock: @clock, logger: TestLogs.logger(@clock), tracer: TestLogs.tracer(@clock))
    db = @dbs[who] ||= ISIS::Database.new(level: 1, clock: @clock, scheduler: @scheduler, log: log)
    orig = @origs[who] ||= ISIS::Originator.new(system_id: IDS[who], database: db, scheduler: @scheduler, log: log,
                                                minimum_interval: 1)
    ISIS::P2pCircuit.new(transport: ISIS::Link::SimulatedTransport.new(wire), scheduler: @scheduler, log: log,
                         name: "#{who}-eth#{n}", system_id: IDS[who], snpa: "00:00:00:00:00:0#{n}",
                         database: db, originator: orig, hello_interval: 1, hello_multiplier: 3)
  end

  def run_until(time)
    while @clock.now < time - 1e-9
      @scheduler.advance(STEP)
      @circuits.each(&:poll)
      yield if block_given?
    end
  end

  # The sequence of A's LSP as +who+ holds it.
  def held(who)
    @dbs[who][@origs[:a].lsp_id]&.sequence || 0
  end

  # A changes twice, 1.05 s apart, between two of the PSNPs that
  # acknowledge, which go every 2 s from each adjacency coming up: the
  # second version is generated while the first awaits its acknowledgement
  # on each hop, which the test checks. Both versions reach C within a
  # second of A storing them.
  def test_a_change_reaches_the_far_end_within_a_second
    run_until(21.05)
    assert @circuits.all?(&:up?)
    assert_equal @origs[:a].sequence, held(:c)

    made = {}
    reached = {}
    watch = lambda do
      made[held(:a)] ||= @clock.now
      reached[held(:c)] ||= @clock.now
    end
    @origs[:a].overload = true
    run_until(22.1, &watch)
    unacknowledged = @dbs.values_at(:a, :b).map { |db| db[@origs[:a].lsp_id].srm.to_a }
    assert_equal [["a-eth1"], ["b-eth3"]], unacknowledged, "the first version awaits its acknowledgement"
    @origs[:a].overload = false
    run_until(40, &watch)

    first = @origs[:a].sequence - 1
    [first, first + 1].each do |sequence|
      assert made[sequence], "A generated #{sequence}"
      assert reached[sequence], "C stored #{sequence}"
      delay = reached[sequence] - made[sequence]
      assert_operator delay, :<, 1.0, "sequence #{sequence} took #{delay.round(2)} s from A to C"
    end
    assert_equal held(:a), held(:c)
  end
end
