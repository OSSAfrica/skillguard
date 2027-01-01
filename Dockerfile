FROM cgr.dev/chainguard/go@sha256:6f5816885d51695ea2bc2713a1bee2d411071267c8f9d5375900974a4124cda2 AS builder

# Use the patched compiler even when the pinned builder image contains an older Go.
ENV GOTOOLCHAIN=go1.26.12

ARG VERSION=dev

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w -X skillguard/cmd.Version=${VERSION} -X skillguard/cmd.Distribution=docker" -o skillguard .

FROM cgr.dev/chainguard/static@sha256:9616212efb30553fb3426d2ce6dc82ff0c0199b209052683a76401331b654b80

COPY --from=builder /app/skillguard /skillguard

USER nonroot

ENTRYPOINT ["/skillguard"]
