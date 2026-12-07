# Builds the stub engine: one Go file, standard library only.
FROM golang:1.26 AS build
WORKDIR /src
COPY main.go .
RUN CGO_ENABLED=0 go build -trimpath -o /engine main.go

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /engine /usr/local/bin/engine
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/engine"]
