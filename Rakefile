# frozen_string_literal: true

require "rake/testtask"

Rake::TestTask.new(:test) do |t|
  # datalink-socket is a path dependency; add its lib too so tests run
  # without bundler.
  t.libs << "lib" << "test" << File.expand_path("../datalink-socket/lib", __dir__) << File.expand_path("../bfd4r", __dir__)
  t.test_files = FileList["test/unit/**/*_test.rb", "test/scenario/**/*_test.rb", "test/docs/**/*_test.rb", "test/exe/**/*_test.rb"]
  t.warning = false
end

# Interop tests against FRR's isisd, and against the Linux kernel's
# forwarding (kernel_*_test.rb). They need root, FRR and iproute2, and
# skip unless ISIS_FRR=1:
#
#   sudo env "PATH=$PATH" ISIS_FRR=1 rake interop
#
# Each file runs in a process of its own, ISIS_INTEROP_JOBS at a time (all
# of them by default; 1 runs them one after another), the largest first.
# Each file's labs are named for it and its pid, so two files never share
# a namespace, an FRR instance or a run directory. A file's output is
# printed whole when it ends, and the task fails if any file failed.
#
# TI-LFA's topologies on real routers (frr_ti_lfa_test.rb) took the FRR
# job from under 4 minutes to 9 to 11 in CI (2026-11-22), so they have a task of their own, interop_ti_lfa, and a
# CI job of their own.
TI_LFA_INTEROP = "test/interop/frr_ti_lfa_test.rb"

# The fault matrix (test/support/fault_matrix.rb): the interop tests that
# measure each group of the fault catalog, each recording what it found,
# then docs/fault-matrix.md written from it. As root, as interop:
#
#   sudo env "PATH=$PATH" ISIS_FRR=1 rake fault_matrix
# They are left out of `rake interop`: CI's interop (TI-LFA) jobs run
# them, a file each (fault_matrix_measure), and its fault-matrix job
# writes and keeps the document (fault_matrix_render). The list here and
# the CI matrix's are held equal by test/docs/ci_fault_matrix_test.rb.
FAULT_MATRIX = %w[test/interop/frr_sr_fault_test.rb test/interop/frr_ti_lfa_test.rb
                  test/interop/kernel_ti_lfa_test.rb test/interop/frr_flex_fault_test.rb
                  test/interop/frr_flex_algo_topology_test.rb test/interop/frr_srv6_fault_test.rb
                  test/interop/frr_srv6_ti_lfa_test.rb test/interop/srv6_flex_algo_topology_test.rb].freeze

desc "Run the FRR interop tests, one process per file, but the fault matrix's"
task :interop do
  run_interop(FileList["test/interop/**/frr_*_test.rb", "test/interop/**/kernel_*_test.rb"].exclude(*FAULT_MATRIX))
end

desc "Run TI-LFA's topologies on real routers, against FRR (needs what interop needs)"
task :interop_ti_lfa do
  run_interop(FileList[TI_LFA_INTEROP])
end

desc "Measure the fault catalog against isisd and FRR, and write docs/fault-matrix.md"
task :fault_matrix do
  require "tmpdir"
  Dir.mktmpdir("isis-matrix") do |dir|
    failed = measure_fault_matrix(FAULT_MATRIX, dir)
    render_fault_matrix(dir)
    abort "interop failed: #{failed.join(', ')}" unless failed.empty?
  end
end

# CI runs the fault matrix in parts, a runner per file, then puts the
# document together (2026-12-08): one file after another took 25 min.
#
#   ISIS_MATRIX_FILES="test/interop/frr_sr_fault_test.rb" ISIS_MATRIX_OUT=out/sr rake fault_matrix_measure
#   ISIS_MATRIX_OUT=out rake fault_matrix_render
desc "Measure part of the fault matrix (ISIS_MATRIX_FILES) into ISIS_MATRIX_OUT"
task :fault_matrix_measure do
  dir = ENV.fetch("ISIS_MATRIX_OUT") { abort "ISIS_MATRIX_OUT names the directory to write to" }
  files = ENV.fetch("ISIS_MATRIX_FILES", FAULT_MATRIX.join(" ")).split
  unknown = files - FAULT_MATRIX
  abort "not in the fault matrix: #{unknown.join(', ')}" unless unknown.empty?
  failed = measure_fault_matrix(files, dir)
  abort "interop failed: #{failed.join(', ')}" unless failed.empty?
end

desc "Write docs/fault-matrix.md from the parts measured under ISIS_MATRIX_OUT"
task :fault_matrix_render do
  render_fault_matrix(ENV.fetch("ISIS_MATRIX_OUT") { abort "ISIS_MATRIX_OUT names the parts' directory" })
end

# Runs +files+ with ISIS_MATRIX_OUT=+dir+, so each records its cells
# there, and writes there the FRR and kernel they ran on. The failed files.
def measure_fault_matrix(files, dir)
  require "etc"
  require "fileutils"
  require "json"
  FileUtils.mkdir_p(dir)
  ENV["ISIS_MATRIX_OUT"] = dir
  # One file at a time: ti_lfa_too_deep's 33 routers beside the other
  # files starved the CPUs and its repair never settled (2026-11-23).
  ENV["ISIS_INTEROP_JOBS"] ||= "1"
  failed = run_interop(FileList[*files], abort_on_failure: false)
  frr = `/usr/lib/frr/isisd --version 2>/dev/null`[/version (\S+)/, 1] || "not found"
  File.write(File.join(dir, "versions.json"), JSON.generate(frr: frr, kernel: Etc.uname[:release]))
  failed
end

# docs/fault-matrix.md from every cells.jsonl and versions.json under +dir+.
def render_fault_matrix(dir)
  require "json"
  require "tmpdir"
  $LOAD_PATH.unshift(*%w[lib test].map { File.expand_path(_1, __dir__) },
                     File.expand_path("../datalink-socket/lib", __dir__), File.expand_path("../bfd4r", __dir__))
  require "isis4r"
  require "support/fault_matrix"
  versions = Dir[File.join(dir, "**", "versions.json")].map { JSON.parse(File.read(_1), symbolize_names: true) }
  abort "no versions.json under #{dir}: nothing was measured" if versions.empty?
  cells = Dir.mktmpdir("isis-matrix-cells") do |all|
    File.write(File.join(all, "cells.jsonl"), Dir[File.join(dir, "**", "cells.jsonl")].sort.map { File.read(_1) }.join)
    FaultMatrix.load(all)
  end
  frr = versions.map { _1[:frr] }.uniq.join(" and ")
  doc = FaultMatrix.render(cells, versions: "isis4r #{ISIS::VERSION}, Ruby #{RUBY_VERSION}, FRR #{frr}",
                                  date: Time.now.utc.strftime("%F"), kernel: versions.map { _1[:kernel] }.uniq.join(" and "))
  File.write(File.expand_path("docs/fault-matrix.md", __dir__), doc)
  puts "wrote docs/fault-matrix.md"
end

# ISIS_INTEROP_ARGS, minitest's own (-n PATTERN, -e PATTERN), go to every
# file: CI runs FRR's half of a topology file apart from isisd's.
def run_interop(list, abort_on_failure: true)
  require "rbconfig"
  require "shellwords"
  require "tempfile"
  extra = Shellwords.split(ENV.fetch("ISIS_INTEROP_ARGS", ""))
  libs = ["lib", "test", File.expand_path("../datalink-socket/lib", __dir__), File.expand_path("../bfd4r", __dir__)].flat_map { |l| ["-I", l] }
  files = list.sort_by { |f| -File.size(f) }
  jobs = Integer(ENV.fetch("ISIS_INTEROP_JOBS", files.size.to_s)).clamp(1, files.size)
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  queue = files.dup
  running = {}
  failed = []
  until queue.empty? && running.empty?
    while running.size < jobs && (file = queue.shift)
      out = Tempfile.new("interop")
      pid = Process.spawn(RbConfig.ruby, "-W0", *libs, file, *extra, %i[out err] => out.path)
      running[pid] = [file, out, Process.clock_gettime(Process::CLOCK_MONOTONIC)]
    end
    pid, status = Process.wait2
    file, out, t0 = running.delete(pid)
    took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0
    puts "==== #{file}: #{status.success? ? 'passed' : 'FAILED'} in #{took.round(1)} s", File.read(out.path)
    out.close!
    failed << file unless status.success?
  end
  puts "interop: #{files.size} files in #{(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).round(1)} s, " \
       "#{jobs} at a time"
  abort "interop failed: #{failed.join(', ')}" if abort_on_failure && !failed.empty?
  failed
end

# Interop tests against Nokia SR Linux, the second independent
# implementation. They need root, docker, containerlab and iproute2, and
# skip unless ISIS_SRL=1:
#
#   sudo env "PATH=$PATH" ISIS_SRL=1 rake interop_srl
Rake::TestTask.new(:interop_srl) do |t|
  t.libs << "lib" << "test" << File.expand_path("../datalink-socket/lib", __dir__) << File.expand_path("../bfd4r", __dir__)
  t.test_files = FileList["test/interop/**/srl_*_test.rb"]
  t.warning = false
end

task default: :test
