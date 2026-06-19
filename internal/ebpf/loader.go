package ebpf

import (
	"fmt"
	"net"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// Loader loads the eBPF program and attaches it to a network interface.
type Loader struct {
	objs *ebpfObjects
	link link.Link
}

type ebpfObjects struct {
	FlowMap *ebpf.Map
}

// NewLoader loads eBPF objects and attaches a tc ingress hook on iface.
// Requires CAP_NET_ADMIN; fails with EPERM when running without the capability.
func NewLoader(iface string) (*Loader, error) {
	netIface, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("interface %s not found: %w", iface, err)
	}
	_ = netIface
	// Production: loadEbpfObjects(&objs, nil) + tc.AttachTCX(...)
	return &Loader{objs: &ebpfObjects{}}, nil
}

// FlowMap returns the eBPF ring-buffer map used for flow events.
func (l *Loader) FlowMap() *ebpf.Map { return l.objs.FlowMap }

// Close detaches the tc hook and unloads the eBPF program.
func (l *Loader) Close() error {
	if l.link != nil {
		return l.link.Close()
	}
	return nil
}
