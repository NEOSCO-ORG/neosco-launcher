#!/usr/bin/env bash
# Package one build output into the launcher's artifact contract.
#
# Usage: ci/package.sh <component> <version> <source> <output.tar.gz> <tag,tag,...>
#
# backend:  source is the Spring Boot jar
# manager:  source is the built dist directory
# mobile:   source is the built dist directory
# kiosk:    source is the built dist directory
# launcher: source is the release binary
set -euo pipefail

component="${1:?component}"
version="${2:?version}"
source="${3:?source}"
output="${4:?output}"
tags_csv="${5:?tags}"

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

runtime=""
case "$component" in
  backend)
    mkdir -p "$stage/bin"
    cp "$source" "$stage/app.jar"
    cat > "$stage/bin/run.sh" <<'SH'
#!/bin/sh
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec java -jar "$DIR/../app.jar" "$@"
SH
    chmod +x "$stage/bin/run.sh"
    runtime='{"type":"process","executable":"bin/run.sh","healthPath":"/actuator/health","stopTimeoutSeconds":30}'
    ;;
  manager|mobile|kiosk)
    cp -R "$source" "$stage/dist"
    runtime='{"type":"static","root":"dist","spa":true}'
    ;;
  launcher)
    mkdir -p "$stage/bin"
    cp "$source" "$stage/bin/sma-launcher"
    chmod +x "$stage/bin/sma-launcher"
    runtime='{"type":"process","executable":"bin/sma-launcher"}'
    ;;
  *)
    echo "unknown component: $component" >&2
    exit 2
    ;;
esac

COMPONENT="$component" VERSION="$version" TAGS="$tags_csv" RUNTIME="$runtime" STAGE="$stage" OUTPUT="$output" \
python3 - <<'PY'
import datetime, json, os, pathlib
component = os.environ["COMPONENT"]
version = os.environ["VERSION"]
tags = [tag.strip() for tag in os.environ["TAGS"].split(",") if tag.strip()]
runtime = json.loads(os.environ["RUNTIME"])
manifest = {
    "manifestVersion": "1",
    "release": {
        "version": version,
        "commit": os.environ.get("CI_COMMIT_SHA", "0" * 40),
        "createdAt": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "pipeline": os.environ.get("CI_PIPELINE_NUMBER", "local"),
    },
    "artifact": {
        "id": f"{component}-{version}",
        "component": component,
        "tags": tags,
        "platform": {
            "os": os.environ.get("SMA_PLATFORM_OS", "any"),
            "arch": os.environ.get("SMA_PLATFORM_ARCH", "any"),
        },
        "payload": {
            "filename": pathlib.Path(os.environ["OUTPUT"]).name,
            "sha256": "0" * 64,
            "size": 1,
        },
        "runtime": runtime,
    },
}
if component == "backend":
    manifest["artifact"]["compatibility"] = {
        "schemaVersion": int(os.environ.get("SMA_SCHEMA_VERSION", "0")),
        "minSchemaVersion": int(os.environ.get("SMA_MIN_SCHEMA_VERSION", "0")),
        "maxSchemaVersion": int(os.environ.get("SMA_MAX_SCHEMA_VERSION", "0")),
        "rollbackSafe": os.environ.get("SMA_ROLLBACK_SAFE", "false").lower() == "true",
    }
pathlib.Path(os.environ["STAGE"], "manifest.json").write_text(json.dumps(manifest, indent=2))
PY

mkdir -p "$(dirname "$output")"
tar -czf "$output" -C "$stage" .
echo "packaged $component $version -> $output"
