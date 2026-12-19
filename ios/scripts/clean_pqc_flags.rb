#!/usr/bin/env ruby
# Remove the manual -loqs / LIBRARY_SEARCH_PATHS workarounds. Xcode links the
# liboqs static-library xcframework natively via the Frameworks build phase
# (ProcessXCFramework copies the right slice into BUILT_PRODUCTS_DIR and links
# it), so the manual flags are redundant and break the sim link. Keep only
# HEADER_SEARCH_PATHS so <oqs/oqs.h> still resolves at compile time.
require 'xcodeproj'

proj_path = File.join(__dir__, '..', 'Runner.xcodeproj')
project = Xcodeproj::Project.open(proj_path)
runner = project.targets.find { |t| t.name == 'Runner' } or abort 'no Runner target'

runner.build_configurations.each do |cfg|
  cfg.build_settings.delete('LIBRARY_SEARCH_PATHS[sdk=iphoneos*]')
  cfg.build_settings.delete('LIBRARY_SEARCH_PATHS[sdk=iphonesimulator*]')
  ld = cfg.build_settings['OTHER_LDFLAGS']
  if ld.is_a?(Array)
    ld = ld.reject { |f| f == '-loqs' }
    ld = ld.first if ld.size == 1 && ld.first == '$(inherited)'
    cfg.build_settings['OTHER_LDFLAGS'] = ld
  end
end

project.save
puts 'cleaned manual link flags'
