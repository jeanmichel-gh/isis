# frozen_string_literal: true

require_relative "../../test_helper"

# RFC 1142 clause 10.1: waitTime := baseTimeValue - Random(baseTimeValue *
# Jitter / 100), Jitter = 25, so a 10 s timer waits "between 7.5 and 10
# seconds".
class TestJitter < Minitest::Test
  # A random source that answers what it is given, for exact arithmetic.
  Fixed = Struct.new(:value) do
    def rand = value
  end

  def test_the_clause_s_bounds
    assert_in_delta 10.0, ISIS::Runtime::Jitter.new(random: Fixed.new(0.0)).call(10), 1e-9
    assert_in_delta 7.5, ISIS::Runtime::Jitter.new(random: Fixed.new(1.0)).call(10), 1e-9
    assert_in_delta 8.75, ISIS::Runtime::Jitter.new(random: Fixed.new(0.5)).call(10), 1e-9
  end

  def test_the_architectural_constant
    assert_equal 25, ISIS::Runtime::Jitter::PERCENT
  end

  def test_uniform_within_a_quarter_and_drawn_each_time
    jitter = ISIS::Runtime::Jitter.new(random: Random.new(3))
    waits = Array.new(1000) { jitter.call(10) }
    waits.each { |w| assert_includes 7.5..10.0, w }
    assert_operator waits.uniq.size, :>, 900
    assert_operator waits.min, :<, 7.6
    assert_operator waits.max, :>, 9.9
  end

  def test_the_same_seed_draws_the_same_waits
    a = ISIS::Runtime::Jitter.new(random: Random.new(5))
    b = ISIS::Runtime::Jitter.new(random: Random.new(5))
    assert_equal Array.new(20) { a.call(30) }, Array.new(20) { b.call(30) }
  end

  def test_zero_and_none
    assert_equal 0.0, ISIS::Runtime::Jitter.new.call(0)
    assert_equal 10.0, ISIS::Runtime::Jitter.new(percent: 0).call(10)
    assert_equal 10.0, ISIS::Runtime::Jitter::NONE.call(10)
  end

  def test_the_scheduler_asks_its_jitter
    sched = ISIS::Runtime::Scheduler.new(ISIS::Runtime::ManualClock.new, jitter: ->(base) { base / 2 })
    assert_equal 5, sched.jittered(10)
    assert_includes 7.5..10.0, ISIS::Runtime::Scheduler.new(ISIS::Runtime::ManualClock.new).jittered(10)
  end
end
