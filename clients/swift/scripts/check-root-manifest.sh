#!/usr/bin/env bash
# Fails when the root Package.swift (what apps resolve by tag) and clients/swift/Package.swift (what
# CI tests) disagree on platforms, dependencies, or the MCD target's dependencies, so an app never
# gets a library built against something the tests did not use.
set -euo pipefail
root=$(git rev-parse --show-toplevel)
dump() { (cd "$1" && swift package dump-package); }
python3 - "$(dump "$root")" "$(dump "$root/clients/swift")" <<'PY'
import json, sys
def shape(raw):
    p = json.loads(raw)
    deps = sorted(json.dumps(d, sort_keys=True) for d in p["dependencies"])
    target = next(t for t in p["targets"] if t["name"] == "MCD")
    return {
        "platforms": sorted(json.dumps(x, sort_keys=True) for x in p["platforms"]),
        "dependencies": deps,
        "MCD dependencies": sorted(json.dumps(d, sort_keys=True) for d in target["dependencies"]),
        "products": sorted(json.dumps(x, sort_keys=True) for x in p["products"]),
    }
root, client = shape(sys.argv[1]), shape(sys.argv[2])
bad = [k for k in root if root[k] != client[k]]
if bad:
    for k in bad:
        print(f"root Package.swift differs from clients/swift/Package.swift in {k}:\n  root:   {root[k]}\n  client: {client[k]}")
    sys.exit(1)
print("root Package.swift matches clients/swift/Package.swift")
PY
