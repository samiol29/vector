#!/usr/bin/env python3
"""THROWAWAY: generates VectorSpike.xcodeproj (no third-party tooling). Team/bundle prefix via env."""
import hashlib, os
TEAM = os.environ.get("TEAM", "7DWM8C64RQ"); PFX = os.environ.get("PFX", "dev.mrithul.vspike")
def oid(s): return hashlib.sha1(s.encode()).hexdigest()[:24].upper()
objs = {}; 
def add(i, d): objs[i] = d
def q(s): return '"%s"' % s.replace('"', '\\"')
def fmt(v, ind=3):
    t = "\t" * ind
    if isinstance(v, dict):
        return "{\n" + "".join(f"{t}\t{k} = {fmt(x, ind+1)};\n" for k, x in v.items()) + t + "}"
    if isinstance(v, list): return "(\n" + "".join(f"{t}\t{fmt(x, ind+1)},\n" for x in v) + t + ")"
    if isinstance(v, int): return str(v)
    s = str(v)
    return s if s.startswith('"') else q(s)

# target specs: name, product, type, bundle id, sources, plist, entitlements, ext flag
T = [
 dict(name="VectorSpike", bid=PFX, dir="App", srcs=["VectorSpikeApp.swift"], shared=["Attributes.swift"], plist="App/Info.plist", ent="Ent/app.entitlements", kind="app"),
 dict(name="VectorSpikeWidgets", bid=PFX+".widgets", dir="Widgets", srcs=["WidgetsBundle.swift"], shared=["Attributes.swift"], plist="Widgets/Info.plist", ent="Ent/widgets.entitlements", kind="appex"),
 dict(name="VectorSpikeNSE", bid=PFX+".nse", dir="NSE", srcs=["NotificationService.swift"], shared=[], plist="NSE/Info.plist", ent="Ent/nse.entitlements", kind="appex"),
 dict(name="VectorProbe", bid=PFX+".probe", dir="App", srcs=["ProbeApp.swift"], shared=[], plist="App/ProbeInfo.plist", ent="Ent/probe.entitlements", kind="app"),
]
root_group_children = []
proj_id = oid("project"); main_group = oid("maingroup"); prod_group = oid("products")
targets, prods = [], []
fileref = {}
def fr(path, typ):
    if path not in fileref:
        i = oid("fr" + path); fileref[path] = i
        add(i, {"isa": "PBXFileReference", "lastKnownFileType": typ, "path": path, "sourceTree": "SOURCE_ROOT"})
    return fileref[path]
appex_products = {}
for t in T:
    n = t["name"]
    pr = oid("prod" + n)
    ptype = "wrapper.application" if t["kind"] == "app" else "wrapper.app-extension"
    add(pr, {"isa": "PBXFileReference", "explicitFileType": ptype, "includeInIndex": 0, "path": n + (".app" if t["kind"] == "app" else ".appex"), "sourceTree": "BUILT_PRODUCTS_DIR"})
    prods.append(pr); appex_products[n] = pr
    bfs = []
    for s in t["srcs"]:
        f = fr(f'{t["dir"]}/{s}', "sourcecode.swift"); b = oid(f"bf{n}{s}"); add(b, {"isa": "PBXBuildFile", "fileRef": f}); bfs.append(b)
    for s in t["shared"]:
        f = fr(f"Shared/{s}", "sourcecode.swift"); b = oid(f"bf{n}shared{s}"); add(b, {"isa": "PBXBuildFile", "fileRef": f}); bfs.append(b)
    fr(t["plist"], "text.plist.xml"); fr(t["ent"], "text.plist.entitlements")
    src = oid("src" + n); add(src, {"isa": "PBXSourcesBuildPhase", "buildActionMask": 2147483647, "files": bfs, "runOnlyForDeploymentPostprocessing": 0})
    fw = oid("fw" + n); add(fw, {"isa": "PBXFrameworksBuildPhase", "buildActionMask": 2147483647, "files": [], "runOnlyForDeploymentPostprocessing": 0})
    rs = oid("rs" + n); add(rs, {"isa": "PBXResourcesBuildPhase", "buildActionMask": 2147483647, "files": [], "runOnlyForDeploymentPostprocessing": 0})
    t["phases"] = [src, fw, rs]; t["prod"] = pr
for t in T:
    n = t["name"]
    deps, embeds = [], []
    if n == "VectorSpike":
        for e in ("VectorSpikeWidgets", "VectorSpikeNSE"):
            tid = oid("target" + e); px = oid("proxy" + e); add(px, {"isa": "PBXContainerItemProxy", "containerPortal": proj_id, "proxyType": 1, "remoteGlobalIDString": tid, "remoteInfo": e})
            d = oid("dep" + e); add(d, {"isa": "PBXTargetDependency", "target": tid, "targetProxy": px}); deps.append(d)
            b = oid("embed" + e); add(b, {"isa": "PBXBuildFile", "fileRef": appex_products[e], "settings": {"ATTRIBUTES": ["RemoveHeadersOnCopy"]}}); embeds.append(b)
        cp = oid("copy" + n); add(cp, {"isa": "PBXCopyFilesBuildPhase", "buildActionMask": 2147483647, "dstPath": "", "dstSubfolderSpec": 13, "files": embeds, "name": "Embed Foundation Extensions", "runOnlyForDeploymentPostprocessing": 0})
        t["phases"].append(cp)
    bs = {
        "ASSETCATALOG_COMPILER_GENERATE_SWIFT_ASSET_SYMBOL_EXTENSIONS": "NO", "CODE_SIGN_STYLE": "Automatic", "DEVELOPMENT_TEAM": TEAM,
        "CODE_SIGN_ENTITLEMENTS": t["ent"], "INFOPLIST_FILE": t["plist"], "GENERATE_INFOPLIST_FILE": "NO",
        "PRODUCT_BUNDLE_IDENTIFIER": t["bid"], "PRODUCT_NAME": "$(TARGET_NAME)", "SWIFT_VERSION": "5.0",
        "TARGETED_DEVICE_FAMILY": "1", "IPHONEOS_DEPLOYMENT_TARGET": "18.0", "SDKROOT": "iphoneos", "MARKETING_VERSION": "1.0", "CURRENT_PROJECT_VERSION": "1",
        "LD_RUNPATH_SEARCH_PATHS": "$(inherited) @executable_path/Frameworks" + (" @executable_path/../../Frameworks" if t["kind"] == "appex" else ""),
        "SWIFT_EMIT_LOC_STRINGS": "NO", "ENABLE_USER_SCRIPT_SANDBOXING": "NO",
    }
    if t["kind"] == "appex": bs["SKIP_INSTALL"] = "YES"
    cfgs = []
    for c in ("Debug", "Release"):
        i = oid(f"cfg{n}{c}"); add(i, {"isa": "XCBuildConfiguration", "buildSettings": bs, "name": c}); cfgs.append(i)
    cl = oid("cl" + n); add(cl, {"isa": "XCConfigurationList", "buildConfigurations": cfgs, "defaultConfigurationIsVisible": 0, "defaultConfigurationName": "Release"})
    tid = oid("target" + n)
    add(tid, {"isa": "PBXNativeTarget", "buildConfigurationList": cl, "buildPhases": t["phases"], "buildRules": [], "dependencies": deps, "name": n, "productName": n, "productReference": t["prod"],
              "productType": "com.apple.product-type.application" if t["kind"] == "app" else "com.apple.product-type.app-extension"})
    targets.append(tid)
pcfg = []
for c in ("Debug", "Release"):
    i = oid("pcfg" + c); add(i, {"isa": "XCBuildConfiguration", "buildSettings": {"ALWAYS_SEARCH_USER_PATHS": "NO", "SWIFT_VERSION": "5.0", "ONLY_ACTIVE_ARCH": "YES" if c == "Debug" else "NO"}, "name": c}); pcfg.append(i)
pcl = oid("pcl"); add(pcl, {"isa": "XCConfigurationList", "buildConfigurations": pcfg, "defaultConfigurationIsVisible": 0, "defaultConfigurationName": "Release"})
add(prod_group, {"isa": "PBXGroup", "children": prods, "name": "Products", "sourceTree": "<group>"})
add(main_group, {"isa": "PBXGroup", "children": list(fileref.values()) + [prod_group], "sourceTree": "<group>"})
add(proj_id, {"isa": "PBXProject", "attributes": {"LastUpgradeCheck": 2700}, "buildConfigurationList": pcl, "compatibilityVersion": '"Xcode 14.0"', "developmentRegion": "en", "hasScannedForEncodings": 0, "knownRegions": ["en", "Base"], "mainGroup": main_group, "productRefGroup": prod_group, "projectDirPath": '""', "projectRoot": '""', "targets": targets})
byisa = {}
for i, d in objs.items(): byisa.setdefault(d["isa"], []).append(i)
out = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tclasses = {\n\t};\n\tobjectVersion = 56;\n\tobjects = {\n"
for isa in sorted(byisa):
    out += f"\n/* Begin {isa} section */\n"
    for i in sorted(byisa[isa]):
        out += f"\t\t{i} = " + fmt({k: v for k, v in objs[i].items()}, 2) + ";\n"
    out += f"/* End {isa} section */\n"
out += f"\t}};\n\trootObject = {proj_id};\n}}\n"
os.makedirs("VectorSpike.xcodeproj", exist_ok=True)
open("VectorSpike.xcodeproj/project.pbxproj", "w").write(out)
print("generated", len(objs), "objects")
