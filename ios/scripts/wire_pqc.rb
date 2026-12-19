#!/usr/bin/env ruby
# Wire the real liboqs PQC bridge into the iOS Runner target.
# Idempotent: safe to re-run. Adds:
#   * Runner/dvma_pqc_bridge_ios.c  (compiled source)
#   * Runner/dvma_pqc_bridge_ios.h  (header, via bridging header)
#   * third_party/liboqs.xcframework (linked + embedded)
#   * HEADER_SEARCH_PATHS entry so <oqs/oqs.h> resolves
require 'xcodeproj'

proj_path = File.join(__dir__, '..', 'Runner.xcodeproj')

# The xcframework is built from the vendored liboqs submodule, not committed.
# Build it on first run (or when missing) so a fresh checkout links cleanly.
xcframework = File.join(__dir__, '..', 'third_party', 'liboqs.xcframework')
unless File.exist?(File.join(xcframework, 'Info.plist'))
  puts 'liboqs.xcframework missing; building from submodule...'
  system(File.join(__dir__, 'build_liboqs.sh')) or abort 'build_liboqs.sh failed'
end

project = Xcodeproj::Project.open(proj_path)
runner = project.targets.find { |t| t.name == 'Runner' } or abort 'no Runner target'

runner_group = project.main_group['Runner'] or abort 'no Runner group'

# --- C shim source + header -------------------------------------------------
c_name = 'dvma_pqc_bridge_ios.c'
h_name = 'dvma_pqc_bridge_ios.h'

unless runner_group.files.any? { |f| f.display_name == c_name }
  ref = runner_group.new_reference(c_name)
  runner.add_file_references([ref])
  puts "added source #{c_name}"
end
unless runner_group.files.any? { |f| f.display_name == h_name }
  runner_group.new_reference(h_name) # header: referenced, not compiled
  puts "added header #{h_name}"
end

# --- liboqs.xcframework ------------------------------------------------------
tp_group = project.main_group['third_party'] ||
           project.main_group.new_group('third_party', 'third_party')
xc_name = 'liboqs.xcframework'
unless tp_group.files.any? { |f| f.display_name == xc_name }
  xc_ref = tp_group.new_reference(xc_name)
  xc_ref.set_last_known_file_type('wrapper.xcframework')
  # Link it.
  runner.frameworks_build_phase.add_file_reference(xc_ref)
  # Embed it (so the device slice ships), via a copy-files phase.
  embed = runner.build_phases.find { |p|
    p.respond_to?(:symbol_dst_subfolder_spec) &&
      p.symbol_dst_subfolder_spec == :frameworks
  }
  embed ||= runner.new_copy_files_build_phase('Embed Frameworks').tap do |p|
    p.symbol_dst_subfolder_spec = :frameworks
  end
  build_file = embed.add_file_reference(xc_ref)
  build_file.settings = { 'ATTRIBUTES' => ['CodeSignOnCopy', 'RemoveHeadersOnCopy'] }
  puts "linked + embedded #{xc_name}"
end

# --- build settings: header search path for <oqs/oqs.h> ---------------------
search = '$(SRCROOT)/third_party/liboqs.xcframework/ios-arm64/Headers'
sim_search = '$(SRCROOT)/third_party/liboqs.xcframework/ios-arm64_x86_64-simulator/Headers'
dev_lib = '$(SRCROOT)/third_party/liboqs.xcframework/ios-arm64'
sim_lib = '$(SRCROOT)/third_party/liboqs.xcframework/ios-arm64_x86_64-simulator'
runner.build_configurations.each do |cfg|
  hsp = cfg.build_settings['HEADER_SEARCH_PATHS'] || ['$(inherited)']
  hsp = [hsp] unless hsp.is_a?(Array)
  [search, sim_search].each { |p| hsp << p unless hsp.include?(p) }
  cfg.build_settings['HEADER_SEARCH_PATHS'] = hsp

  # Static-library xcframework: the Frameworks phase registers it, but the
  # linker needs the slice dir on LIBRARY_SEARCH_PATHS and an explicit -loqs.
  # Use SDK-conditional settings so sim/device each pick the right slice.
  cfg.build_settings['LIBRARY_SEARCH_PATHS[sdk=iphoneos*]'] =
    ['$(inherited)', dev_lib]
  cfg.build_settings['LIBRARY_SEARCH_PATHS[sdk=iphonesimulator*]'] =
    ['$(inherited)', sim_lib]
  ldflags = cfg.build_settings['OTHER_LDFLAGS'] || ['$(inherited)']
  ldflags = [ldflags] unless ldflags.is_a?(Array)
  ldflags << '-loqs' unless ldflags.include?('-loqs')
  cfg.build_settings['OTHER_LDFLAGS'] = ldflags
end

project.save
puts 'project saved'
