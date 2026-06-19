package ebpf

// FlowKey identifies a network flow (5-tuple).
type FlowKey struct {
	SrcIP    [4]byte
	DstIP    [4]byte
	SrcPort  uint16
	DstPort  uint16
	Protocol uint8
	_        [3]byte // alignment padding
}

// FlowValue accumulates statistics for a flow.
type FlowValue struct {
	ByteCount   uint64
	PacketCount uint64
	FirstSeen   uint64 // nanoseconds since epoch
	LastSeen    uint64
}

// FlowEvent is emitted from the ring buffer for each sampled flow update.
type FlowEvent struct {
	Key   FlowKey
	Value FlowValue
}
