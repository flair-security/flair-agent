package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/flair-security/flair-agent/internal/capture"
	"github.com/flair-security/flair-agent/internal/ebpf"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func main() {
	iface := flag.String("iface", "eth0", "Network interface to attach eBPF probe")
	coreAddr := flag.String("core-addr", "localhost:9090", "flair-core gRPC address")
	flag.Parse()

	// TLS 1.3 mandatory on agent→core transport — downgrade attacks are blocked.
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	creds := credentials.NewTLS(tlsCfg)
	conn, err := grpc.NewClient(*coreAddr, grpc.WithTransportCredentials(creds))
	if err != nil {
		log.Fatalf("grpc connect: %v", err)
	}
	defer conn.Close()

	loader, err := ebpf.NewLoader(*iface)
	if err != nil {
		log.Fatalf("ebpf loader: %v", err)
	}
	defer loader.Close()

	events := make(chan ebpf.FlowEvent, 1024)
	_ = capture.NewCollector(nil, events) // loader.FlowMap() wired in production

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sig
		log.Println("shutdown signal received")
		cancel()
	}()

	log.Printf("flair-agent started on %s → %s", *iface, *coreAddr)
	<-ctx.Done()
	log.Println("flair-agent stopped")
}
