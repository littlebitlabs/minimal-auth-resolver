# Builds the resolver from source into a static binary on a shell-less image.
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# VERSION overrides the stamp; by default the binary gets the VERSION file.
ARG VERSION=
RUN CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION:-$(cat VERSION)}" -o /resolver ./cmd/resolver

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /resolver /usr/local/bin/resolver
EXPOSE 8788
# The image has no shell or curl: the binary probes its own /healthz.
HEALTHCHECK CMD ["/usr/local/bin/resolver", "-healthz"]
ENTRYPOINT ["/usr/local/bin/resolver"]
