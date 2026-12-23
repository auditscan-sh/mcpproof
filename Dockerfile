FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mcpproof ./cmd/mcpproof

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/mcpproof /usr/local/bin/mcpproof
USER nonroot:nonroot
ENTRYPOINT ["mcpproof"]
