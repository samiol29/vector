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
uitests_group = proj.main_group.new_group('VectorUITests', 'VectorUITests')

app = proj.new_target(:application, 'Vector', :ios, '18.0')
widgets = proj.new_target(:app_extension, 'VectorWidgets', :ios, '18.0')
nse = proj.new_target(:app_extension, 'VectorNotificationService', :ios, '18.0')
tests = proj.new_target(:unit_test_bundle, 'VectorTests', :ios, '18.0')
uitests = proj.new_target(:ui_test_bundle, 'VectorUITests', :ios, '18.0')

# local package
pkg = proj.new(Xcodeproj::Project::Object::XCLocalSwiftPackageReference)
pkg.relative_path = 'Packages/VectorKit'
proj.root_object.package_references << pkg
[app, widgets, nse].each do |t|
  dep = proj.new(Xcodeproj::Project::Object::XCSwiftPackageProductDependency)
  dep.product_name = 'VectorKit'
  t.package_product_dependencies << dep
  bf = proj.new(Xcodeproj::Project::Object::PBXBuildFile)
  bf.product_ref = dep
  t.frameworks_build_phase.files << bf
end

Dir.glob(File.join(root, 'Vector/**/*.swift')).sort.each do |f|
  rel = f.sub(File.join(root, 'Vector') + '/', '')
  dirs = File.dirname(rel).split('/').reject { |d| d == '.' }
  g = app_group
  dirs.each { |d| g = g[d] || g.new_group(d, d) }
  app.add_file_references([g.new_file(File.basename(f))])
end
Dir.glob(File.join(root, 'VectorUITests/*.swift')).sort.each { |f| uitests.add_file_references([uitests_group.new_file(File.basename(f))]) }
Dir.glob(File.join(root, 'VectorTests/*.swift')).sort.each { |f| tests.add_file_references([tests_group.new_file(File.basename(f))]) }
widgets_group = proj.main_group.new_group('VectorWidgets', 'VectorWidgets')
nse_group = proj.main_group.new_group('VectorNotificationService', 'VectorNotificationService')
Dir.glob(File.join(root, 'VectorWidgets/*.swift')).sort.each { |f| widgets.add_file_references([widgets_group.new_file(File.basename(f))]) }
Dir.glob(File.join(root, 'VectorNotificationService/*.swift')).sort.each { |f| nse.add_file_references([nse_group.new_file(File.basename(f))]) }
widgets_group.new_file('Info.plist'); widgets_group.new_file('VectorWidgets.entitlements')
nse_group.new_file('Info.plist'); nse_group.new_file('VectorNotificationService.entitlements')
app_group.new_file('Info.plist')
app_group.new_file('Info-Simulator.plist')
app_group.new_file('Vector.entitlements')

[app, tests, uitests, widgets, nse].each do |t|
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
  s['PRODUCT_BUNDLE_IDENTIFIER'] = '$(APP_BUNDLE_ID)'
  s['INFOPLIST_FILE'] = 'Vector/Info.plist'
  s['INFOPLIST_FILE[sdk=iphonesimulator*]'] = 'Vector/Info-Simulator.plist' # loopback-only ATS exception for the end-to-end tests; device builds never see it
  s['CODE_SIGN_ENTITLEMENTS'] = 'Vector/Vector.entitlements'
  s['ASSETCATALOG_COMPILER_APPICON_NAME'] = ''
  s['LD_RUNPATH_SEARCH_PATHS'] = '$(inherited) @executable_path/Frameworks'
end
{ widgets => ['VectorWidgets', 'widgets'], nse => ['VectorNotificationService', 'nse'] }.each do |t, (dir, suffix)|
  t.build_configurations.each do |c|
    s = c.build_settings
    s['PRODUCT_NAME'] = dir
    s['PRODUCT_BUNDLE_IDENTIFIER'] = "$(APP_BUNDLE_ID).#{suffix}"
    s['INFOPLIST_FILE'] = "#{dir}/Info.plist"
    s['CODE_SIGN_ENTITLEMENTS'] = "#{dir}/#{dir}.entitlements"
    s['SKIP_INSTALL'] = 'YES'
    s['LD_RUNPATH_SEARCH_PATHS'] = '$(inherited) @executable_path/Frameworks @executable_path/../../Frameworks'
    s['APPLICATION_EXTENSION_API_ONLY'] = 'YES'
  end
end
app.add_dependency(widgets)
app.add_dependency(nse)
embed = app.new_copy_files_build_phase('Embed Foundation Extensions')
embed.symbol_dst_subfolder_spec = :plug_ins
[widgets, nse].each do |t|
  f = embed.add_file_reference(t.product_reference)
  f.settings = { 'ATTRIBUTES' => ['RemoveHeadersOnCopy'] }
end
tests.build_configurations.each do |c|
  s = c.build_settings
  s['PRODUCT_NAME'] = 'VectorTests'
  s['PRODUCT_BUNDLE_IDENTIFIER'] = '$(APP_BUNDLE_ID).tests'
  s['BUNDLE_LOADER'] = '$(TEST_HOST)'
  s['TEST_HOST'] = '$(BUILT_PRODUCTS_DIR)/Vector.app/$(BUNDLE_EXECUTABLE_FOLDER_PATH)/Vector'
  s['GENERATE_INFOPLIST_FILE'] = 'YES'
  s['CODE_SIGN_ENTITLEMENTS'] = ''
end
tests.add_dependency(app)
uitests.add_dependency(app)
uitests.build_configurations.each do |c|
  s = c.build_settings
  s['PRODUCT_NAME'] = 'VectorUITests'
  s['PRODUCT_BUNDLE_IDENTIFIER'] = '$(APP_BUNDLE_ID).uitests'
  s['TEST_TARGET_NAME'] = 'Vector'
  s['GENERATE_INFOPLIST_FILE'] = 'YES'
  s['CODE_SIGN_ENTITLEMENTS'] = ''
end

proj.save

# a shared scheme with the test target
scheme = Xcodeproj::XCScheme.new
scheme.add_build_target(app)
scheme.add_build_target(widgets)
scheme.add_build_target(nse)
scheme.add_test_target(tests)
scheme.add_test_target(uitests)
scheme.set_launch_target(app)
scheme.save_as(path, 'Vector', true)
puts "wrote #{path}"
