# ---- build ----
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /threatmap .

# ---- runtime: distroless, non-root, no shell ----
FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /app
COPY --from=build /threatmap ./threatmap
COPY public ./public
USER nonroot:nonroot
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s CMD ["/app/threatmap", "-healthcheck"]
ENTRYPOINT ["/app/threatmap"]
