#!/bin/zsh
# usage: trial.sh <scheme> [entitlements-basename]   builds for the physical iPhone (device registered via -destination)
cd "$(dirname $0)"; SCHEME=${1:-VectorProbe}; ENT=${2:-}
EXTRA=(); [[ -n $ENT ]] && EXTRA=(CODE_SIGN_ENTITLEMENTS=Ent/$ENT.entitlements)
xcodebuild -project VectorSpike.xcodeproj -scheme $SCHEME -configuration Debug -destination 'id=00008101-000E6DE021A0001E' \
  -allowProvisioningUpdates -derivedDataPath build "${EXTRA[@]}" build 2>&1
