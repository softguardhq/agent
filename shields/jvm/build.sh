#!/usr/bin/env bash
# Builds shield-agent.jar — plain javac + jar, no Maven/Gradle (none of
# this project's other Rust/TS tooling needs them, so this stays a
# single self-contained script rather than introducing a new build
# system for one small jar). Phase A / proof-of-concept scope — see
# shields/README.md.
set -euo pipefail
cd "$(dirname "$0")"

JAVA_HOME_BIN="${JAVA_HOME:+$JAVA_HOME/bin/}"
JAVAC="${JAVA_HOME_BIN}javac"
JAVA="${JAVA_HOME_BIN}java"
JAR="${JAVA_HOME_BIN}jar"

mkdir -p libs classes
BB_VERSION=1.15.11
JSON_VERSION=20250107

# SHA-1 of each pinned jar, confirmed against Maven Central's own
# published .sha1 for that exact artifact+version before being recorded
# here — a build whose downloaded bytes don't match is a supply-chain
# red flag, not a transient fetch error, so fetch() below treats a
# mismatch as fatal rather than silently continuing.
BB_SHA1="f61886478e0f9ee4c21d09574736f0ff45e0a46c"
BB_AGENT_SHA1="a38b16385e867f59a641330f0362ebe742788ed8"
JSON_SHA1="a1b5f0b5a1ce018b93a691c57ffc7d141b3a10f1"

fetch() {
  local out="$1" url="$2" expected_sha1="$3"
  if [ ! -f "$out" ]; then
    echo "fetching $out"
    curl -sL -o "$out" "$url"
  fi
  local actual_sha1
  actual_sha1=$(shasum -a 1 "$out" | cut -d' ' -f1)
  if [ "$actual_sha1" != "$expected_sha1" ]; then
    echo "CHECKSUM MISMATCH for $out: expected $expected_sha1, got $actual_sha1" >&2
    rm -f "$out"
    exit 1
  fi
}

fetch libs/byte-buddy.jar       "https://repo1.maven.org/maven2/net/bytebuddy/byte-buddy/${BB_VERSION}/byte-buddy-${BB_VERSION}.jar"             "$BB_SHA1"
fetch libs/byte-buddy-agent.jar "https://repo1.maven.org/maven2/net/bytebuddy/byte-buddy-agent/${BB_VERSION}/byte-buddy-agent-${BB_VERSION}.jar" "$BB_AGENT_SHA1"
fetch libs/json.jar             "https://repo1.maven.org/maven2/org/json/json/${JSON_VERSION}/json-${JSON_VERSION}.jar"                          "$JSON_SHA1"

rm -rf classes && mkdir classes
"$JAVAC" -cp "libs/byte-buddy.jar:libs/byte-buddy-agent.jar:libs/json.jar" -d classes $(find src -name "*.java")

( cd classes && "$JAR" --create --file ../shield-agent.jar --manifest ../manifest.txt . )

echo "built shield-agent.jar"
