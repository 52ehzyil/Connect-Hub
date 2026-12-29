package mactun

import (
	"bytes"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	want := []byte{0x45, 0, 0, 20, 1, 2, 3}
	if err := WriteFrame(&buf, FramePacket, want); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(&buf, FrameConfig, []byte(`{"mtu":1400}`)); err != nil {
		t.Fatal(err)
	}
	k, got, err := ReadFrame(&buf)
	if err != nil || k != FramePacket || !bytes.Equal(got, want) {
		t.Fatalf("first frame: kind=%d got=%v err=%v", k, got, err)
	}
	k, got, err = ReadFrame(&buf)
	if err != nil || k != FrameConfig || string(got) != `{"mtu":1400}` {
		t.Fatalf("second frame: kind=%d got=%s err=%v", k, got, err)
	}
}

func TestOversizeFrameRejected(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, FramePacket, make([]byte, MaxFrameSize+1)); err == nil {
		t.Fatal("oversize write accepted")
	}
	var hdr [5]byte
	hdr[0] = FramePacket
	hdr[1], hdr[2], hdr[3], hdr[4] = 0xFF, 0xFF, 0xFF, 0xFF
	if _, _, err := ReadFrame(bytes.NewReader(hdr[:])); err == nil {
		t.Fatal("oversize read accepted")
	}
}
