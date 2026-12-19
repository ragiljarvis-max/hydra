// Go reference vectors for the Goose port of turbotunnel QueuePacketConn.
// Copied into dnstt/dnstt-client/lib/ by scripts/parity_queue.sh, run, and
// removed — the submodule is not modified.
//
// Output (pipe-delimited, in execution order):
//   VEC|write|<label>|<addr>|<datahex>|<retlen>
//   VEC|out|<label>|<addr>|<hex|EMPTY>
//   VEC|stash|<label>|<addr>|<datahex>|<0|1>
//   VEC|unstash|<label>|<addr>|<hex|EMPTY>
//   VEC|incoming|<label>|<addr>|<datahex>
//   VEC|read|<label>|<hex>|<addrid>

package dnstt_client

import (
	"encoding/hex"
	"fmt"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/turbotunnel"
)

type gooseParityAddr struct{ id int }

func (a gooseParityAddr) Network() string { return "gp" }
func (a gooseParityAddr) String() string  { return fmt.Sprintf("gp%d", a.id) }

func gooseParityBool(b bool) int {
	if b {
		return 1
	}
	return 0
}

func TestGooseParityQueue(t *testing.T) {
	pc := turbotunnel.NewQueuePacketConn(turbotunnel.DummyAddr{}, 0)
	defer pc.Close()

	write := func(label string, id int, data []byte) {
		n, err := pc.WriteTo(data, gooseParityAddr{id})
		if err != nil {
			t.Fatalf("WriteTo: %v", err)
		}
		fmt.Printf("VEC|write|%s|%d|%s|%d\n", label, id, hex.EncodeToString(data), n)
	}
	out := func(label string, id int) {
		q := pc.OutgoingQueue(gooseParityAddr{id})
		select {
		case p, ok := <-q:
			if !ok {
				fmt.Printf("VEC|out|%s|%d|CLOSED\n", label, id)
				return
			}
			fmt.Printf("VEC|out|%s|%d|%s\n", label, id, hex.EncodeToString(p))
		default:
			fmt.Printf("VEC|out|%s|%d|EMPTY\n", label, id)
		}
	}
	stash := func(label string, id int, data []byte) {
		ok := pc.Stash(data, gooseParityAddr{id})
		fmt.Printf("VEC|stash|%s|%d|%s|%d\n", label, id, hex.EncodeToString(data),
			gooseParityBool(ok))
	}
	unstash := func(label string, id int) {
		q := pc.Unstash(gooseParityAddr{id})
		select {
		case p, ok := <-q:
			if !ok {
				fmt.Printf("VEC|unstash|%s|%d|CLOSED\n", label, id)
				return
			}
			fmt.Printf("VEC|unstash|%s|%d|%s\n", label, id, hex.EncodeToString(p))
		default:
			fmt.Printf("VEC|unstash|%s|%d|EMPTY\n", label, id)
		}
	}
	incoming := func(label string, id int, data []byte) {
		pc.QueueIncoming(data, gooseParityAddr{id})
		fmt.Printf("VEC|incoming|%s|%d|%s\n", label, id, hex.EncodeToString(data))
	}
	read := func(label string) {
		var buf [512]byte
		n, addr, err := pc.ReadFrom(buf[:])
		if err != nil {
			t.Fatalf("ReadFrom: %v", err)
		}
		fmt.Printf("VEC|read|%s|%s|%d\n", label, hex.EncodeToString(buf[:n]),
			addr.(gooseParityAddr).id)
	}

	// A: FIFO per peer, independent queues.
	write("a1", 1, []byte("aa"))
	write("a2", 2, []byte("bb"))
	write("a3", 1, []byte("cc"))
	out("a4", 1)
	out("a5", 1)
	out("a6", 1)
	out("a7", 2)
	out("a8", 2)

	// B: stash semantics.
	stash("b1", 1, []byte("st1"))
	stash("b2", 1, []byte("st2"))
	unstash("b3", 1)
	unstash("b4", 1)
	stash("b5", 1, []byte("st3"))
	write("b6", 1, []byte("q"))
	out("b7", 1)
	stash("b8", 2, []byte("x"))
	unstash("b9", 2)
	unstash("b10", 1)
	unstash("b11", 1)

	// C: incoming FIFO with source address tags.
	incoming("c1", 1, []byte("p1"))
	incoming("c2", 2, []byte("p2"))
	incoming("c3", 1, []byte("p3"))
	read("c4")
	read("c5")
	read("c6")

	// D: outgoing queue capacity 128; extra packets dropped, queue stays usable.
	for i := 0; i < 130; i++ {
		write(fmt.Sprintf("d%03d", i), 3, []byte{byte(i)})
	}
	for i := 0; i < 128; i++ {
		out(fmt.Sprintf("e%03d", i), 3)
	}
	out("e128", 3)
	write("f1", 3, []byte{0x99})
	out("f2", 3)
	out("f3", 3)

	// E: incoming queue capacity 128; excess dropped, queue stays usable.
	for i := 0; i < 130; i++ {
		incoming(fmt.Sprintf("g%03d", i), 2, []byte{byte(0x80 + (i % 16))})
	}
	for i := 0; i < 128; i++ {
		read(fmt.Sprintf("h%03d", i))
	}
	incoming("i1", 2, []byte{0x77})
	read("i2")
}
