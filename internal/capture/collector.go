package capture

import (
	"context"
	"encoding/binary"
	"fmt"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/flair-security/flair-agent/internal/ebpf"
)

// Collector reads FlowEvents from an eBPF ring buffer and publishes them.
type Collector struct {
	reader *ringbuf.Reader
	events chan<- ebpf.FlowEvent
}

// NewCollector creates a Collector that reads from reader and publishes to events.
func NewCollector(reader *ringbuf.Reader, events chan<- ebpf.FlowEvent) *Collector {
	return &Collector{reader: reader, events: events}
}

// Run blocks reading events until ctx is cancelled or an unrecoverable error occurs.
func (c *Collector) Run(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return c.reader.Close()
		default:
		}
		record, err := c.reader.Read()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("ringbuf read: %w", err)
		}
		var event ebpf.FlowEvent
		if err := parseFlowEvent(record.RawSample, &event); err != nil {
			continue
		}
		select {
		case c.events <- event:
		case <-ctx.Done():
			return nil
		}
	}
}

func parseFlowEvent(data []byte, e *ebpf.FlowEvent) error {
	if len(data) < 40 {
		return fmt.Errorf("short record: %d bytes", len(data))
	}
	copy(e.Key.SrcIP[:], data[0:4])
	copy(e.Key.DstIP[:], data[4:8])
	e.Key.SrcPort = binary.BigEndian.Uint16(data[8:10])
	e.Key.DstPort = binary.BigEndian.Uint16(data[10:12])
	e.Key.Protocol = data[12]
	e.Value.ByteCount = binary.LittleEndian.Uint64(data[16:24])
	e.Value.PacketCount = binary.LittleEndian.Uint64(data[24:32])
	e.Value.FirstSeen = binary.LittleEndian.Uint64(data[32:40])
	return nil
}
