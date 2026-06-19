FROM golang:1.22 AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    libbpf-dev clang llvm linux-headers-generic && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 GOOS=linux go build -trimpath -o /flair-agent ./cmd/agent

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libbpf0 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /flair-agent /flair-agent
# Non-root: requires CAP_NET_ADMIN + CAP_SYS_PTRACE at runtime (set in compose/helm)
USER nobody
ENTRYPOINT ["/flair-agent"]
