FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/ravenring ./cmd/ravenring

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ravenring /usr/local/bin/ravenring
USER nonroot:nonroot
EXPOSE 8762
ENTRYPOINT ["/usr/local/bin/ravenring"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8762", "-listen-any"]
