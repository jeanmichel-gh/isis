# frozen_string_literal: true

require_relative "../test_helper"
require "yaml"
require "open3"
require "rbconfig"

# CI runs the fault matrix a file per runner, from a list of its own in
# .github/workflows/ci.yml. A file added to the Rakefile's FAULT_MATRIX
# and not to that list would never run in CI, and its group would show
# "not run" in docs/fault-matrix.md. This holds the two lists equal.
class TestCiFaultMatrix < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  def rakefile_list
    list = File.read(File.join(ROOT, "Rakefile"))[/^FAULT_MATRIX = %w\[(.*?)\]/m, 1] or flunk "no FAULT_MATRIX in the Rakefile"
    list.split
  end

  # The lab image copies the tree without .github/, and runs this suite.
  def ci
    path = File.join(ROOT, ".github/workflows/ci.yml")
    skip "no .github/workflows/ci.yml here (an image without it)" unless File.exist?(path)
    YAML.safe_load_file(path, aliases: true)
  end

  def test_ci_runs_every_fault_matrix_file
    parts = ci.dig("jobs", "interop-ti-lfa", "strategy", "matrix", "include") or flunk "no matrix in interop-ti-lfa"
    assert_equal rakefile_list.sort, parts.map { _1.fetch("file") }.uniq.sort
  end

  def test_each_part_has_its_own_name
    parts = ci.dig("jobs", "interop-ti-lfa", "strategy", "matrix", "include")
    names = parts.map { _1.fetch("part") }
    assert_equal names.uniq, names
  end

  def test_ci_waits_for_the_document
    assert_includes ci.dig("jobs", "ci", "needs"), "fault-matrix"
    assert_equal %w[changes interop-ti-lfa interop-ti-lfa-weekly], ci.dig("jobs", "fault-matrix", "needs")
  end

  # The three topology files run their FRR half, test_frr_*, weekly and
  # the rest on every pull request, by minitest's -n and -e. Each test of
  # every fault matrix file must run in exactly one part, read from the
  # files' real test names.
  def test_every_test_runs_in_exactly_one_part
    parts = %w[interop-ti-lfa interop-ti-lfa-weekly].flat_map { ci.dig("jobs", _1, "strategy", "matrix", "include") }
    rakefile_list.each do |file|
      names = names_in(file)
      refute_empty names, file
      runs = parts.select { _1["file"] == file }.flat_map { selected(names, _1["args"].to_s.split) }
      assert_equal names, runs.sort, "#{file}: each test in one part, once"
    end
  end

  def test_the_weekly_job_is_frr_alone_and_off_pull_requests
    job = ci.dig("jobs", "interop-ti-lfa-weekly")
    assert_includes job["if"], "github.event_name == 'schedule'"
    refute_includes job["if"], "pull_request"
    job.dig("strategy", "matrix", "include").each do |part|
      selected(names_in(part["file"]), part["args"].to_s.split).each { assert_match(/\Atest_frr_/, _1) }
    end
  end

  # The names minitest runs for +args+: -n PATTERN keeps, -e PATTERN
  # drops, each a /regexp/ or a name.
  def selected(names, args)
    pattern = ->(a) { a.start_with?("/") ? Regexp.new(a[1..-2]) : /\A#{Regexp.escape(a)}\z/ }
    keep = args.each_cons(2).select { |flag, _| flag == "-n" }.map { |_, v| pattern.(v) }
    drop = args.each_cons(2).select { |flag, _| flag == "-e" }.map { |_, v| pattern.(v) }
    names.select { |n| (keep.empty? || keep.any? { _1.match?(n) }) && drop.none? { _1.match?(n) } }
  end

  # The test methods +file+ defines, read in a process of its own:
  # loading an interop test here would run it with this suite. exit!
  # (status 0) skips minitest's own run at exit.
  def names_in(file)
    code = "require './#{file}'; Minitest.seed = 1; " \
           "puts Minitest::Runnable.runnables.flat_map(&:runnable_methods); $stdout.flush; exit!(0)"
    out, err, status = Open3.capture3(RbConfig.ruby, "-W0", "-Ilib", "-Itest", "-e", code, chdir: ROOT)
    assert status.success?, "reading #{file}'s tests: #{err}"
    out.split.sort
  end
end
