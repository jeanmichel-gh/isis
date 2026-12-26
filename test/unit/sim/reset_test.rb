# frozen_string_literal: true

require_relative "../../test_helper"
require_relative "../../support/sim_host"

# What is not as the topology file says, and the area put back
# (routescope docs/design/injectors-and-simulators.md, step 6).
class TestSimReset < Minitest::Test
  def setup
    @clock = ISIS::Runtime::ManualClock.new
    @scheduler = ISIS::Runtime::Scheduler.new(@clock, jitter: ISIS::Runtime::Jitter::NONE)
    @log = ISIS::Runtime::Log.new(clock: @clock)
    wires = Hash.new { |h, k| h[k] = ISIS::Link::SimulatedWire.new }
    topology = ISIS::Sim::Topology.from_hash({
      "simulator" => { "system_id" => "0000.0000.0009", "hostname" => "s1", "interfaces" => %w[a b], "minimum_lsp_interval" => 1 },
      "grid" => { "rows" => 2, "columns" => 2, "loopbacks" => "10.200.0.0/24" },
      "segment_routing" => {}, "srv6" => { "block" => "fc00::/32" },
      "routers" => [{ "name" => "r2c2", "attached" => true,
                      "prefixes" => [{ "prefix" => "30.0.0.0/24", "count" => 2 }, { "prefix" => "31.0.0.0/24" }] }],
      "links" => [{ "from" => "s1", "to" => "r1c1" }, { "from" => "r1c1", "to" => "r2c2", "metric" => 7, "state" => "down" }]
    })
    @sim = ISIS::Sim::Simulator.new(topology, clock: @clock, scheduler: @scheduler, log: @log,
                                              host: SimHost.new(wires, { "a" => "00:00:00:00:00:09", "b" => "00:00:00:00:01:09" }))
    @sim.start
    run_for(5)
  end

  def run_for(seconds)
    (seconds * 2).ceil.times do
      @scheduler.advance(0.5)
      @sim.step(wait: 0)
    end
  end

  def texts = @sim.changes.map { _1[:text] }

  # Every LSP the simulator holds, by its ID, without its sequence,
  # checksum and lifetime.
  def contents
    @sim.router.databases.transform_values do |db|
      db.entries.reject { |e| e.placeholder? || e.purged? }.to_h { |e| [e.lsp_id_s, e.lsp.tlvs.map(&:to_shex).sort] }
    end
  end

  def test_nothing_changed_nothing_done
    assert_equal [], @sim.changes
    before = @log.events.size
    assert_equal({ undone: [] }, @sim.reset)
    assert_equal before, @log.events.size
  end

  def test_what_changed_is_listed_and_undone
    before = contents
    @sim.link_metric("r1c1--r1c2", 100)
    @sim.link_down("r1c1--r2c1")
    @sim.link_up("r1c1--r2c2")
    @sim.router_overload("r1c1", true)
    @sim.router_attached("r2c2", false)
    @sim.prefixes_withdraw("r2c2", "30.0.0.0/24")
    @sim.locator_withdraw("r1c2")
    @sim.neighbor_stop(circuit: "b")
    assert_equal ["hellos stopped on b", "r1c1 overload on", "r1c1--r1c2 metric 10 to 100", "r1c1--r2c1 down", "r1c1--r2c2 up",
                  "r1c2 locator withdrawn", "r2c2 30.0.0.0/24 withdrawn", "r2c2 attached bit off"], texts.sort
    assert_includes @sim.changes, { kind: :metric, name: "r1c1--r1c2", from: 10, to: 100, text: "r1c1--r1c2 metric 10 to 100" }
    run_for(3)
    refute_equal before, contents
    listed = @sim.changes
    assert_equal listed, @sim.reset[:undone]
    assert_equal [], @sim.changes
    run_for(5)
    assert_equal before, contents
  end

  def test_a_value_put_back_by_hand_is_no_change
    @sim.router_overload("r1c1", true)
    @sim.router_overload("r1c1", false)
    @sim.link_toggle("r1c1--r1c2")
    @sim.link_toggle("r1c1--r1c2")
    assert_equal [], @sim.changes
  end

  def test_after_a_flush_and_with_aging_off
    before = contents
    @sim.link_metric("s1--r1c1", 50)
    @sim.flush
    assert_equal ["s1--r1c1 metric 10 to 50", "every simulated LSP purged"], texts
    run_for(2)
    @sim.reset
    run_for(5)
    assert_equal [[], before], [@sim.changes, contents]
    @sim.aging = false
    assert_equal ["aging off"], texts
    @sim.reset
    run_for(5)
    assert_equal [true, true, before], [@sim.aging?, @sim.generating?, contents]
  end

  def test_a_flap_ends_and_is_not_listed_after_it
    @sim.link_flap("r1c1--r1c2", count: 2, interval: 1)
    run_for(0.5)
    assert_equal ["r1c1--r1c2 flapping", "r1c1--r1c2 down"], texts
    @sim.reset
    run_for(5)
    assert_equal [[], true], [@sim.changes, @sim.link("r1c1--r1c2").up?]
    @sim.link_flap("r1c1--r1c2", count: 1, interval: 1)
    run_for(3)
    assert_equal [], @sim.changes, "it ended by itself"
  end

  def test_a_fault_and_a_behaviour
    before = contents
    @sim.fault(ISIS::Fault.names.first, router: "r1c1")
    @sim.behave(:stale_lsp, router: "r2c2")
    run_for(2)
    assert_equal ["behaviour stale_lsp r2c2 running", "faults in r1c1"], texts
    @sim.reset
    run_for(5)
    assert_equal [[], nil, before], [@sim.changes, @sim.behaviour, contents]
  end

  # srgb_change puts TLVs in as a fault does; they are the behaviour's.
  def test_a_behaviour_that_injects_is_one_change
    before = contents
    @sim.behave(:srgb_change, router: "r1c1")
    assert_equal ["behaviour srgb_change r1c1 running"], texts
    @sim.reset
    run_for(5)
    assert_equal [[], before], [@sim.changes, contents]
  end
end
