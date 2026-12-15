FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
ENV GOTOOLCHAIN=local CGO_ENABLED=0
COPY . .
ARG TARGETOS
ARG TARGETARCH
RUN test "$(go env GOVERSION)" = "go$(awk '$1 == "go" {print $2}' go.mod)" && \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -mod=readonly -trimpath \
    -o /out/alisa-ha-adapter ./cmd/alisa-ha-adapter

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /out/alisa-ha-adapter /usr/local/bin/
USER 10001:10001
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/alisa-ha-adapter"]
CMD ["--help"]
