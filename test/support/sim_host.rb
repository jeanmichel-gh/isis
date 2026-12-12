# frozen_string_literal: true

# A Router's host for tests: each interface name is a simulated wire,
# shared by every router that names it, and forwarding goes to a
# recorder.
class SimHost
  attr_reader :adapters

  def initialize(wires, macs)
    @wires = wires
    @macs = macs
    @adapters = {}
    @link_locals = {}
  end

  def link(name)
    { transport: ISIS::Link::SimulatedTransport.new(@wires[name]), snpa: @macs.fetch(name),
      link_local: link_local(name), mtu: mtus[name] }
  end

  # An interface's MTU, as Router::Host#mtu reads it from sysfs; none
  # unless a test sets it.
  def mtus = (@mtus ||= {})

  # An interface's IPv6 link-local addresses, as Router::Host#link_local
  # reads them: fe80:: and the MAC's last octet, unless a test set them in
  # +link_locals+, as a kernel still doing DAD has none.
  attr_reader :link_locals

  def link_local(name) = @link_locals.fetch(name) { ["fe80::#{@macs.fetch(name)[-2..]}"] }

  # What tells the router a link lost carrier: none unless a test sets a
  # Link::SimulatedCarrier.
  attr_accessor :carrier

  def forwarding(level, interfaces:, source: nil)
    (@sources ||= {})[level] = source
    @adapters[level] = SimAdapter.new(interfaces)
  end

  # The source: each level's adapter was made with, by level.
  def sources = @sources || {}

  # The host's routes for redistribution: none unless a test sets them.
  attr_writer :routes

  def route_source = self

  # What an interface with bfd: true asks for sessions through: a FakeBfd
  # (test/support/fake_bfd.rb) a test hands in.
  attr_writer :bfd_client

  def bfd_client = @bfd_client || raise(ArgumentError, "this SimHost has no bfd_client")

  def routes = @routes || []

  # The SRv6 dummy the router asked for, and what to answer: nil, it is
  # there, unless a test sets why not.
  attr_reader :srv6_device
  attr_writer :srv6_refusal

  def srv6(device)
    @srv6_device = device
    @srv6_refusal
  end

  # The interfaces Router#link_down_routes asked to pass over when down.
  attr_reader :link_down

  def ti_lfa(names)
    @link_down = names
    nil
  end
end

# A Recorder that also answers what the router asks of an adapter.
class SimAdapter < ISIS::Forwarding::Recorder
  attr_reader :interfaces, :flushes

  def initialize(interfaces)
    super()
    @interfaces = interfaces
    @flushes = 0
  end

  def flush = @flushes += 1
  def close = nil
end

