# frozen_string_literal: true

module ISIS
  module Runtime
    # Jitter on a periodic timer, RFC 1142 clause 10.1: "all periodic
    # timers, the expiration of which can cause the transmission of PDUs,
    # shall have jitter introduced", so the timers of many systems do not
    # become synchronised. The clause's algorithm takes a uniformly
    # distributed random value of at most Jitter percent of the base and
    # subtracts it:
    #
    #   maximumTimeModifier := baseTimeValue * Jitter / 100;
    #   randomTimeModifier := Random(maximumTimeModifier);
    #   waitTime := baseTimeValue - randomTimeModifier;
    #
    # with the architectural constant Jitter = 25 (RFC 1142 clause 7.5.1,
    # Table 2). So a ten second hello timer runs "at random
    # intervals of between 7.5 and 10 seconds": jitter only shortens.
    #
    # The random source is injected, as the clock is, so a run on a
    # ManualClock with a seeded Random repeats exactly; pass-through
    # equivalence relies on it. The clause asks for a resolution of 100 ms
    # or better; a Float of seconds is finer than that.
    class Jitter
      # The architectural constant Jitter, in percent (RFC 1142 clause 7.5.1, Table 2).
      PERCENT = 25

      attr_reader :percent

      def initialize(random: Random.new, percent: PERCENT)
        @random = random
        @percent = Float(percent)
      end

      # +base+ seconds less a uniform random part of at most +percent+ of it.
      def call(base)
        base = Float(base)
        return base unless base.positive? && @percent.positive?

        base - (@random.rand * base * @percent / 100.0)
      end

      # The base unchanged: for a test that counts exact intervals, a
      # mechanism object replaced like any other.
      NONE = ->(base) { Float(base) }
    end
  end
end
