#!/usr/bin/env ruby
# Regenerates ios/Vector.xcodeproj. Run: GEM_PATH=$(gem env gempath) ruby ios/tools/generate_project.rb
require 'fileutils'
require 'xcodeproj'
root = File.expand_path('..', __dir__)
path = File.join(root, 'Vector.xcodeproj')
FileUtils.rm_rf(path)
proj = Xcodeproj::Project.new(path)
proj.root_object.attributes['LastUpgradeCheck'] = '2700'

cfg = proj.new_file('Config.xcconfig')

app_group = proj.main_group.new_group('Vector', 'Vector')
tests_group = proj.main_group.new_group('VectorTests', 'VectorTests')

app = proj.new_target(:application, 'Vector', :ios, '18.0')
tests = proj.new_target(:unit_test_bundle, 'VectorTests', :ios, '18.0')

# local package
pkg = proj.new(Xcodeproj::Project::Object::XCLocalSwiftPackageReference)
pkg.relative_path = 'Packages/VectorKit'
proj.root_object.package_references << pkg
dep = proj.new(Xcodeproj::Project::Object::XCSwiftPackageProductDependency)
dep.product_name = 'VectorKit'
app.package_product_dependencies << dep
bf = proj.new(Xcodeproj::Project::Object::PBXBuildFile)
bf.product_ref = dep
app.frameworks_build_phase.files << bf

Dir.glob(File.join(root, 'Vector/**/*.swift')).sort.each do |f|
  rel = f.sub(File.join(root, 'Vector') + '/', '')
  dirs = File.dirname(rel).split('/').reject { |d| d == '.' }
  g = app_group
  dirs.each { |d| g = g[d] || g.new_group(d, d) }
  app.add_file_references([g.new_file(File.basename(f))])
end
Dir.glob(File.join(root, 'VectorTests/*.swift')).sort.each { |f| tests.add_file_references([tests_group.new_file(File.basename(f))]) }
app_group.new_file('Info.plist')
app_group.new_file('Vector.entitlements')

[app, tests].each do |t|
  t.build_configurations.each do |c|
    c.base_configuration_reference = cfg
    s = c.build_settings
    s['SWIFT_VERSION'] = '6.0'
    s['SWIFT_STRICT_CONCURRENCY'] = 'complete'
    s['IPHONEOS_DEPLOYMENT_TARGET'] = '18.0'
    s['TARGETED_DEVICE_FAMILY'] = '1'
    s['CODE_SIGN_STYLE'] = 'Automatic'
    s['SDKROOT'] = 'iphoneos'
    s['SUPPORTED_PLATFORMS'] = 'iphoneos iphonesimulator'
    s['ENABLE_USER_SCRIPT_SANDBOXING'] = 'YES'
    s['GENERATE_INFOPLIST_FILE'] = 'NO'
  end
end
app.build_configurations.each do |c|
  s = c.build_settings
  s['PRODUCT_NAME'] = 'Vector'
  s['PRODUCT_BUNDLE_IDENTIFIER'] = '$(PRODUCT_BUNDLE_IDENTIFIER)'
  s['INFOPLIST_FILE'] = 'Vector/Info.plist'
  s['CODE_SIGN_ENTITLEMENTS'] = 'Vector/Vector.entitlements'
  s['ASSETCATALOG_COMPILER_APPICON_NAME'] = ''
  s['LD_RUNPATH_SEARCH_PATHS'] = '$(inherited) @executable_path/Frameworks'
end
tests.build_configurations.each do |c|
  s = c.build_settings
  s['PRODUCT_NAME'] = 'VectorTests'
  s['PRODUCT_BUNDLE_IDENTIFIER'] = '$(PRODUCT_BUNDLE_IDENTIFIER).tests'
  s['BUNDLE_LOADER'] = '$(TEST_HOST)'
  s['TEST_HOST'] = '$(BUILT_PRODUCTS_DIR)/Vector.app/$(BUNDLE_EXECUTABLE_FOLDER_PATH)/Vector'
  s['GENERATE_INFOPLIST_FILE'] = 'YES'
  s['CODE_SIGN_ENTITLEMENTS'] = ''
end
tests.add_dependency(app)

proj.save

# a shared scheme with the test target
scheme = Xcodeproj::XCScheme.new
scheme.add_build_target(app)
scheme.add_test_target(tests)
scheme.set_launch_target(app)
scheme.save_as(path, 'Vector', true)
puts "wrote #{path}"
