#!/bin/sh
set -eu

work=$(mktemp -d)
export ADAPTER_HOME="$work/home"
project="adapter-smoke-$(basename "$work" | tr -cd '[:alnum:]' | tr '[:upper:]' '[:lower:]')"
compose() {
    docker compose --env-file /dev/null -p "$project" -f compose.yaml "$@"
}
cleanup() {
    if [ -f "$work/started" ]; then
        compose down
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

if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf 'image=%s\n' "$image" >> "$GITHUB_OUTPUT"
fi
