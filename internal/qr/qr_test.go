package qr

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

const payload = "vector://pair?u=https%3A%2F%2Fmrithuls-macbook-air.tailbf23e4.ts.net&c=ABCDE12345"

func TestStructure(t *testing.T) {
	for _, n := range []int{1, 10, 40, 80, 120, 151, 213} {
		m, err := Encode(bytes.Repeat([]byte("a"), n))
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		size := len(m)
		if (size-17)%4 != 0 || size < 21 || size > 57 {
			t.Fatalf("%d bytes: size %d", n, size)
		}
		// finder patterns and the dark module
		for _, o := range [][2]int{{0, 0}, {size - 7, 0}, {0, size - 7}} {
			if !m[o[1]][o[0]] || !m[o[1]+3][o[0]+3] || m[o[1]+1][o[0]+1] {
				t.Fatalf("%d bytes: finder at %v is wrong", n, o)
			}
		}
		if !m[size-8][8] {
			t.Fatal("dark module")
		}
		// timing patterns alternate
		for i := 8; i < size-8; i++ {
			if m[6][i] != (i%2 == 0) || m[i][6] != (i%2 == 0) {
				t.Fatalf("timing pattern broken at %d", i)
			}
		}
	}
	if _, err := Encode(bytes.Repeat([]byte("a"), 214)); !errors.Is(err, ErrTooLong) {
		t.Fatalf("214 bytes: %v", err)
	}
}

func TestFormatAndVersionInformationAreValidBCH(t *testing.T) {
	// known format strings for level M (ISO 18004 Annex C): mask 0 = 101010000010010
	if got := formatBits(0); got != 0b101010000010010 {
		t.Fatalf("format bits mask 0 = %015b", got)
	}
	if got := formatBits(5); got != 0b100000011001110 {
		t.Fatalf("format bits mask 5 = %015b", got)
	}
	if got := versionBits(7); got != 0b000111110010010100 {
		t.Fatalf("version 7 = %018b", got)
	}
}

func TestReedSolomonKnownVector(t *testing.T) {
	// the worked example of ISO 18004: "01234567" in version 1-M
	data := []byte{0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11}
	got := rsRemainder(data, 10)
	want := []byte{0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55}
	if !bytes.Equal(got, want) {
		t.Fatalf("ec = % X, want % X", got, want)
	}
}

func TestRenderings(t *testing.T) {
	m, err := Encode([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	if s := m.Terminal(); strings.Count(s, "\n") != (len(m)+8+1)/2 || !strings.Contains(s, "█") {
		t.Fatal("terminal rendering")
	}
	if len(m.Inverted()) == 0 || m.Inverted() == m.Terminal() {
		t.Fatal("inverted rendering")
	}
	a, b := m.PNG(8), m.PNG(8)
	if !bytes.Equal(a, b) || !bytes.HasPrefix(a, []byte("\x89PNG")) {
		t.Fatal("png")
	}
	// the checked-in fixture is what the iOS tests decode with CoreImage
	if os.Getenv("VECTOR_WRITE_FIXTURES") == "1" {
		if err := os.WriteFile("../../test/fixtures/qr/pair.png", a, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile("../../test/fixtures/qr/pair.png")
	if err != nil || !bytes.Equal(want, a) {
		t.Fatalf("test/fixtures/qr/pair.png is stale (run with VECTOR_WRITE_FIXTURES=1): %v", err)
	}
}
