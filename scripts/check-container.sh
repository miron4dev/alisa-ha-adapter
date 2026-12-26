#!/bin/sh
set -eu

work=$(mktemp -d)
export ADAPTER_HOME="$work/home"
export BROKER_HOME="$work/broker-home"
project="adapter-smoke-$(basename "$work" | tr -cd '[:alnum:]' | tr '[:upper:]' '[:lower:]')"
broker_project="broker-smoke-$(basename "$work" | tr -cd '[:alnum:]' | tr '[:upper:]' '[:lower:]')"
compose() {
    docker compose --env-file /dev/null -p "$project" -f compose.yaml "$@"
}
broker_compose() {
    docker compose --env-file /dev/null -p "$broker_project" -f compose.broker.yaml "$@"
}
cleanup() {
    if [ -f "$work/started" ]; then
        compose down
    fi
    if [ -f "$work/broker-started" ]; then
        broker_compose down
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# Test the context filter itself, even for files the final stage never copies.
context="$work/context"
mkdir -p "$context/secrets" "$context/cmd/alisa-ha-adapter" "$context/internal/testdata"
cp .dockerignore go.mod "$context/"
echo synthetic > "$context/secrets/ha_token"
touch "$context/cmd/alisa-ha-adapter/key.pem" "$context/internal/testdata/example.go"
touch "$context/cmd/alisa-ha-adapter/main.go" "$context/cmd/alisa-ha-adapter/main_test.go"
docker build -f - --output "type=local,dest=$work/filtered" "$context" <<'EOF'
FROM scratch
COPY . .
EOF
(cd "$work/filtered" && find . -type f | sort) > "$work/files"
printf '%s\n' ./cmd/alisa-ha-adapter/main.go ./go.mod | diff -u - "$work/files"

version="${VERSION:-dev}"
commit="${COMMIT:-$(git rev-parse --short=12 HEAD 2>/dev/null || echo none)}"
docker build --platform linux/amd64 \
    --build-arg "VERSION=$version" \
    --build-arg "COMMIT=$commit" \
    --load --iidfile "$work/id" .
image=$(cat "$work/id")
echo "Testing $image"
docker image inspect "$image" | jq -e '.[0] |
    .Os == "linux" and .Architecture == "amd64" and
    .Config.User == "10001:10001" and
    .Config.Entrypoint == ["/usr/local/bin/alisa-ha-adapter"]'
version_out=$(docker run --rm --platform linux/amd64 "$image" version)
echo "Image version: $version_out"
if [ "$commit" != "none" ]; then
    printf '%s\n' "$version_out" | grep -qF "($commit)"
fi

if ADAPTER_IMAGE_ID='' compose config --quiet 2>/dev/null; then
    echo "Compose accepted an empty image ID" >&2
    exit 1
fi
export ADAPTER_IMAGE_ID=${image#sha256:}
compose config --format json | jq -e '.services.adapter.command == ["serve", "--config", "/etc/alisa-ha-adapter/adapter.yaml"]' >/dev/null

# Override only command to --help for the mount/hardening smoke loop.
cat > "$work/help.yaml" <<'EOF'
services:
  adapter:
    command: ["--help"]
EOF
smoke_compose() {
    docker compose --env-file /dev/null -p "$project" -f compose.yaml -f "$work/help.yaml" "$@"
}

for dir in config secrets tls state; do
    mkdir -p "$ADAPTER_HOME/$dir"
done
touch "$work/started"
if smoke_compose create --no-build adapter 2>"$work/error"; then
    echo "Compose accepted a missing installation directory" >&2
    exit 1
fi
grep -qF "$ADAPTER_HOME/installation" "$work/error" || { cat "$work/error" >&2; exit 1; }
mkdir "$ADAPTER_HOME/installation"

previous=''
for run in 1 2; do
    smoke_compose up --force-recreate --no-build --exit-code-from adapter
    cid=$(smoke_compose ps -aq adapter)
    test "$cid" != "$previous"
    previous=$cid
    docker logs "$cid" | grep -F 'Usage: alisa-ha-adapter'
    docker container inspect "$cid" | jq -e --arg image "$image" --arg home "$ADAPTER_HOME" '
        .[0] |
        .Image == $image and .Config.User == "10001:10001" and
        .Config.StopSignal == "SIGTERM" and .Config.StopTimeout == 30 and
        (.HostConfig |
            .ReadonlyRootfs and (.Privileged | not) and
            .CapDrop == ["ALL"] and (.CapAdd | length) == 0 and
            .SecurityOpt == ["no-new-privileges:true"] and
            .NetworkMode != "host" and .PidMode != "host" and .IpcMode == "none" and
            .RestartPolicy.Name == "no" and
            .LogConfig.Type == "local" and .LogConfig.Config["max-size"] == "10m" and
            .LogConfig.Config["max-file"] == "3" and
            .Tmpfs == {"/run/alisa-ha-adapter":"rw,noexec,nosuid,nodev,size=1m,mode=0700,uid=10001,gid=10001"}) and
        (all(.Mounts[]; .Type == "bind")) and
        (.Mounts | map([.Destination, .Source, .RW]) | sort) == [
            ["/etc/alisa-ha-adapter", $home+"/config", false],
            ["/run/secrets", $home+"/secrets", false],
            ["/run/tls", $home+"/tls", false],
            ["/var/lib/alisa-ha-adapter", $home+"/state", true],
            ["/var/lib/alisa-ha-installation", $home+"/installation", true]
        ]'
    if [ "$run" = 1 ]; then
        echo state > "$ADAPTER_HOME/state/marker"
        echo installation > "$ADAPTER_HOME/installation/marker"
    fi
done

docker cp "$cid:/var/lib/alisa-ha-adapter/marker" "$work/state"
docker cp "$cid:/var/lib/alisa-ha-installation/marker" "$work/installation"
grep -qx state "$work/state"
grep -qx installation "$work/installation"
docker cp "$cid:/etc/ssl/certs/ca-certificates.crt" "$work/roots"
grep -q 'BEGIN CERTIFICATE' "$work/roots"

# Build and verify the hardened alisa-ha-broker image and compose.broker.yaml.
docker build --platform linux/amd64 --target broker \
    --build-arg "VERSION=$version" \
    --build-arg "COMMIT=$commit" \
    --load --iidfile "$work/broker-id" .
broker_image=$(cat "$work/broker-id")
echo "Testing broker $broker_image"
docker image inspect "$broker_image" | jq -e '.[0] |
    .Os == "linux" and .Architecture == "amd64" and
    .Config.User == "10001:10001" and
    .Config.Entrypoint == ["/usr/local/bin/alisa-ha-broker"]'
broker_version_out=$(docker run --rm --platform linux/amd64 "$broker_image" version)
echo "Broker image version: $broker_version_out"
if [ "$commit" != "none" ]; then
    printf '%s\n' "$broker_version_out" | grep -qF "($commit)"
fi

if BROKER_IMAGE_ID='' broker_compose config --quiet 2>/dev/null; then
    echo "Broker Compose accepted an empty image ID" >&2
    exit 1
fi
export BROKER_IMAGE_ID=${broker_image#sha256:}
broker_compose config --format json | jq -e '.services.broker.command == ["serve", "--config", "/etc/alisa-ha-broker/broker.yaml"]' >/dev/null

cat > "$work/broker-help.yaml" <<'EOF'
services:
  broker:
    command: ["--help"]
EOF
smoke_broker_compose() {
    docker compose --env-file /dev/null -p "$broker_project" -f compose.broker.yaml -f "$work/broker-help.yaml" "$@"
}

for dir in config secrets tls state installation; do
    mkdir -p "$BROKER_HOME/$dir"
done
touch "$work/broker-started"
smoke_broker_compose up --force-recreate --no-build --exit-code-from broker
bcid=$(smoke_broker_compose ps -aq broker)
docker logs "$bcid" | grep -F 'Usage: alisa-ha-broker'
docker container inspect "$bcid" | jq -e --arg image "$broker_image" --arg home "$BROKER_HOME" '
    .[0] |
    .Image == $image and .Config.User == "10001:10001" and
    .Config.StopSignal == "SIGTERM" and .Config.StopTimeout == 30 and
    (.HostConfig |
        .ReadonlyRootfs and (.Privileged | not) and
        .CapDrop == ["ALL"] and (.CapAdd | length) == 0 and
        .SecurityOpt == ["no-new-privileges:true"] and
        .NetworkMode != "host" and .PidMode != "host" and .IpcMode == "none" and
        .RestartPolicy.Name == "no" and
        .LogConfig.Type == "local" and .LogConfig.Config["max-size"] == "10m" and
        .LogConfig.Config["max-file"] == "3" and
        .Tmpfs == {"/run/alisa-ha-broker":"rw,noexec,nosuid,nodev,size=1m,mode=0700,uid=10001,gid=10001"}) and
    (all(.Mounts[]; .Type == "bind")) and
    (.Mounts | map([.Destination, .Source, .RW]) | sort) == [
        ["/etc/alisa-ha-broker", $home+"/config", false],
        ["/run/secrets", $home+"/secrets", false],
        ["/run/tls", $home+"/tls", false],
        ["/var/lib/alisa-ha-broker", $home+"/state", true],
        ["/var/lib/alisa-ha-broker-installation", $home+"/installation", true]
    ]'

if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf 'image=%s\n' "$image" >> "$GITHUB_OUTPUT"
    printf 'broker_image=%s\n' "$broker_image" >> "$GITHUB_OUTPUT"
fi
