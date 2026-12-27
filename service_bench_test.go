package anytls

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"testing"
	"time"
)

func BenchmarkMultiServiceThroughput(b *testing.B) {
	for _, size := range []int{4096, 65536} {
		b.Run(fmt.Sprintf("%dKiB", size/1024), func(b *testing.B) {
			s := startServer(b, context.Background(), nil)
			conn := s.open(b, "one")
			check(b, conn.SetDeadline(time.Time{}))
			data := bytes.Repeat([]byte{0x77}, size)
			reply := make([]byte, size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if err := conn.WriteBuffer(makeBlock(conn, data)); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(conn, reply); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			if !bytes.Equal(data, reply) {
				b.Fatal("echo mismatch")
			}
		})
	}
}
