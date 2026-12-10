package engine

import (
	"net"
	"runtime"
	"testing"
	"time"

	"net-merge/internal/nics"
)

// idleRelayHeap opens n idle relayed flows (nothing is sent) and returns the heap they hold.
func idleRelayHeap(t *testing.T, n int) (heapBytes uint64, closeAll func()) {
	t.Helper()
	s := NewScheduler([]nics.Nic{nic("a", "127.0.0.2", 1)})
	var ends []net.Conn
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < n; i++ {
		client, clientPeer := net.Pipe()
		up, upPeer := net.Pipe()
		ends = append(ends, clientPeer, upPeer)
		sl := s.Acquire(nil)
		go Relay(client, up, sl, Fam4, s)
	}
	time.Sleep(300 * time.Millisecond) // let every pump reach its first blocking Read
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	return after.HeapAlloc - before.HeapAlloc, func() {
		for _, c := range ends {
			c.Close()
		}
	}
}

func TestIdleRelayFlowsStayCheap(t *testing.T) {
	const n = 1000
	heap, closeAll := idleRelayHeap(t, n)
	defer closeAll()
	per := heap / n
	t.Logf("%d idle relayed flows hold %.1f MB, %d KB each", n, float64(heap)/1e6, per/1024)
	// Two pumps per flow. Before the fix each held a 128 KB buffer while blocked in Read (~256 KB
	// per flow); an idle flow has no use for it.
	if per > 64<<10 {
		t.Errorf("an idle relayed flow holds %d KB; want under 64 KB", per/1024)
	}
}

// tcpPair returns the two ends of a loopback TCP connection.
func tcpPair(t testing.TB) (a, b net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); ch <- c }()
	a, err = net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return a, <-ch
}

// Bytes must arrive intact and in order while the relay switches between its small and large
// buffers, with writes of every size: tiny ones (small buffer), exactly one small buffer, and
// bursts much bigger than the large one.
func TestRelayIntegrityAcrossBufferSwitches(t *testing.T) {
	s := NewScheduler([]nics.Nic{nic("a", "127.0.0.2", 1)})
	clientApp, clientSide := tcpPair(t)
	upSide, server := tcpPair(t)
	go Relay(clientSide, upSide, s.Acquire(nil), Fam4, s)

	sizes := []int{1, 100, smallBufSize, smallBufSize + 1, 5000, bigBufSize, bigBufSize * 3, 17, 2 << 20, 3, smallBufSize, 1 << 20}
	var payload []byte
	seed := byte(7)
	for _, n := range sizes {
		chunk := make([]byte, n)
		for i := range chunk {
			seed = seed*131 + 17
			chunk[i] = seed
		}
		payload = append(payload, chunk...)
	}
	go func() {
		off := 0
		for _, n := range sizes {
			clientApp.Write(payload[off : off+n])
			off += n
			time.Sleep(time.Millisecond) // lets some reads come back short, so the buffer shrinks
		}
		clientApp.Close()
	}()
	got := make([]byte, 0, len(payload))
	buf := make([]byte, 64<<10)
	server.SetReadDeadline(time.Now().Add(20 * time.Second))
	for len(got) < len(payload) {
		n, err := server.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			break
		}
	}
	if len(got) != len(payload) {
		t.Fatalf("got %d bytes, want %d", len(got), len(payload))
	}
	for i := range got {
		if got[i] != payload[i] {
			t.Fatalf("byte %d differs", i)
		}
	}
}

func BenchmarkRelayThroughput(b *testing.B) {
	s := NewScheduler([]nics.Nic{nic("a", "127.0.0.2", 1)})
	clientApp, clientSide := tcpPair(b)
	upSide, server := tcpPair(b)
	go Relay(clientSide, upSide, s.Acquire(nil), Fam4, s)
	go func() {
		chunk := make([]byte, 256<<10)
		for {
			if _, err := clientApp.Write(chunk); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 256<<10)
	b.SetBytes(int64(len(buf)))
	b.ResetTimer()
	for got := 0; got < b.N*len(buf); {
		n, err := server.Read(buf)
		if err != nil {
			b.Fatal(err)
		}
		got += n
	}
}
