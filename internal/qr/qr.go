// Package qr is a small QR Code encoder (ISO/IEC 18004): byte mode, error correction level M, versions 1–10, using only the
// standard library. It exists so `vector pair` can show the pairing payload as a QR code in the terminal without a
// third-party dependency. Its output is checked against Apple's decoder (CoreImage) by the iOS tests.
package qr

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/png"
	"strings"
)

// ErrTooLong means the payload does not fit in version 10 at level M (213 bytes).
var ErrTooLong = errors.New("qr: payload too long (max 213 bytes)")

// Matrix is a square grid of modules; true is dark.
type Matrix [][]bool

type block struct{ count, data int }

// level M per version 1..10: error-correction codewords per block and the block groups.
var eccPerBlock = [...]int{0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26}
var groups = [...][2]block{
	1: {{1, 16}, {}}, 2: {{1, 28}, {}}, 3: {{1, 44}, {}}, 4: {{2, 32}, {}}, 5: {{2, 43}, {}},
	6: {{4, 27}, {}}, 7: {{4, 31}, {}}, 8: {{2, 38}, {2, 39}}, 9: {{3, 36}, {2, 37}}, 10: {{4, 43}, {1, 44}},
}
var alignment = [...][]int{1: nil, 2: {6, 18}, 3: {6, 22}, 4: {6, 26}, 5: {6, 30}, 6: {6, 34}, 7: {6, 22, 38}, 8: {6, 24, 42}, 9: {6, 26, 46}, 10: {6, 28, 50}}

func dataCapacity(v int) int {
	g := groups[v]
	return g[0].count*g[0].data + g[1].count*g[1].data
}

// Encode builds the QR matrix for data.
func Encode(data []byte) (Matrix, error) {
	v := 0
	for c := 1; c <= 10; c++ {
		bits := 4 + 8 + 8*len(data) // mode + count (8 bits up to v9, 16 from v10) + data
		if c >= 10 {
			bits += 8
		}
		if (bits+7)/8 <= dataCapacity(c) {
			v = c
			break
		}
	}
	if v == 0 {
		return nil, ErrTooLong
	}
	cw := interleave(codewords(data, v), v)
	size := 17 + 4*v
	best, bestScore := Matrix(nil), 1<<30
	for mask := 0; mask < 8; mask++ {
		m, reserved := base(v, size)
		place(m, reserved, cw)
		applyMask(m, reserved, mask)
		drawFormat(m, mask)
		if s := penalty(m); s < bestScore {
			best, bestScore = m, s
		}
	}
	return best, nil
}

// ---------------------------------------------------------------- data

type bitBuf struct {
	b []byte
	n int
}

func (w *bitBuf) put(val, bits int) {
	for i := bits - 1; i >= 0; i-- {
		if w.n%8 == 0 {
			w.b = append(w.b, 0)
		}
		if val>>uint(i)&1 == 1 {
			w.b[w.n/8] |= 0x80 >> uint(w.n%8)
		}
		w.n++
	}
}

func codewords(data []byte, v int) []byte {
	var w bitBuf
	w.put(0b0100, 4)
	if v >= 10 {
		w.put(len(data), 16)
	} else {
		w.put(len(data), 8)
	}
	for _, c := range data {
		w.put(int(c), 8)
	}
	capBits := dataCapacity(v) * 8
	for t := 0; t < 4 && w.n < capBits; t++ {
		w.put(0, 1)
	}
	for w.n%8 != 0 {
		w.put(0, 1)
	}
	for pad := 0; len(w.b) < dataCapacity(v); pad++ {
		if pad%2 == 0 {
			w.b = append(w.b, 0xEC)
		} else {
			w.b = append(w.b, 0x11)
		}
	}
	return w.b
}

func interleave(data []byte, v int) []byte {
	g := groups[v]
	var datas, eccs [][]byte
	off := 0
	for _, grp := range g {
		for i := 0; i < grp.count; i++ {
			blk := data[off : off+grp.data]
			off += grp.data
			datas = append(datas, blk)
			eccs = append(eccs, rsRemainder(blk, eccPerBlock[v]))
		}
	}
	var out []byte
	maxData := g[0].data
	if g[1].count > 0 {
		maxData = g[1].data
	}
	for i := 0; i < maxData; i++ {
		for _, b := range datas {
			if i < len(b) {
				out = append(out, b[i])
			}
		}
	}
	for i := 0; i < eccPerBlock[v]; i++ {
		for _, e := range eccs {
			out = append(out, e[i])
		}
	}
	return out
}

// ---------------------------------------------------------------- Reed–Solomon over GF(256), polynomial 0x11D

var exp, logt [512]int

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		exp[i], logt[x] = x, i
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		exp[i] = exp[i-255]
	}
}

func gmul(a, b int) int {
	if a == 0 || b == 0 {
		return 0
	}
	return exp[logt[a]+logt[b]]
}

func rsRemainder(data []byte, n int) []byte {
	gen := []int{1}
	for i := 0; i < n; i++ {
		next := make([]int, len(gen)+1)
		for j, c := range gen {
			next[j] ^= c
			next[j+1] ^= gmul(c, exp[i])
		}
		gen = next
	}
	rem := make([]int, n)
	for _, b := range data {
		f := int(b) ^ rem[0]
		copy(rem, rem[1:])
		rem[n-1] = 0
		for i := 0; i < n; i++ {
			rem[i] ^= gmul(gen[i+1], f)
		}
	}
	out := make([]byte, n)
	for i, r := range rem {
		out[i] = byte(r)
	}
	return out
}

// ---------------------------------------------------------------- matrix

func base(v, size int) (Matrix, [][]bool) {
	m := make(Matrix, size)
	res := make([][]bool, size)
	for i := range m {
		m[i], res[i] = make([]bool, size), make([]bool, size)
	}
	set := func(x, y int, dark bool) {
		if x >= 0 && y >= 0 && x < size && y < size {
			m[y][x], res[y][x] = dark, true
		}
	}
	finder := func(cx, cy int) {
		for dy := -1; dy <= 7; dy++ {
			for dx := -1; dx <= 7; dx++ {
				dark := dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6 && (dx == 0 || dx == 6 || dy == 0 || dy == 6 || (dx >= 2 && dx <= 4 && dy >= 2 && dy <= 4))
				set(cx+dx, cy+dy, dark)
			}
		}
	}
	finder(0, 0)
	finder(size-7, 0)
	finder(0, size-7)
	for i := 8; i < size-8; i++ {
		set(i, 6, i%2 == 0)
		set(6, i, i%2 == 0)
	}
	pos := alignment[v]
	for _, ay := range pos {
		for _, ax := range pos {
			if (ax == 6 && ay == 6) || (ax == 6 && ay == pos[len(pos)-1]) || (ay == 6 && ax == pos[len(pos)-1]) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					set(ax+dx, ay+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	reserve := func(x, y int) { // format areas are drawn later; the timing pattern keeps its modules
		if !res[y][x] {
			set(x, y, false)
		}
	}
	for i := 0; i < 9; i++ {
		reserve(8, i)
		reserve(i, 8)
	}
	for i := 0; i < 8; i++ {
		reserve(size-1-i, 8)
		reserve(8, size-1-i)
	}
	set(8, size-8, true) // the dark module
	if v >= 7 {
		bits := versionBits(v)
		for i := 0; i < 18; i++ {
			dark := bits>>uint(i)&1 == 1
			set(size-11+i%3, i/3, dark)
			set(i/3, size-11+i%3, dark)
		}
	}
	return m, res
}

func place(m Matrix, res [][]bool, cw []byte) {
	size := len(m)
	bit := 0
	total := len(cw) * 8
	up := true
	for x := size - 1; x > 0; x -= 2 {
		if x == 6 {
			x--
		}
		for i := 0; i < size; i++ {
			y := i
			if up {
				y = size - 1 - i
			}
			for dx := 0; dx < 2; dx++ {
				cx := x - dx
				if res[y][cx] {
					continue
				}
				if bit < total {
					m[y][cx] = cw[bit/8]>>(7-uint(bit%8))&1 == 1
					bit++
				}
			}
		}
		up = !up
	}
}

func applyMask(m Matrix, res [][]bool, mask int) {
	for y := range m {
		for x := range m[y] {
			if res[y][x] {
				continue
			}
			var flip bool
			switch mask {
			case 0:
				flip = (x+y)%2 == 0
			case 1:
				flip = y%2 == 0
			case 2:
				flip = x%3 == 0
			case 3:
				flip = (x+y)%3 == 0
			case 4:
				flip = (y/2+x/3)%2 == 0
			case 5:
				flip = x*y%2+x*y%3 == 0
			case 6:
				flip = (x*y%2+x*y%3)%2 == 0
			default:
				flip = ((x+y)%2+x*y%3)%2 == 0
			}
			if flip {
				m[y][x] = !m[y][x]
			}
		}
	}
}

func formatBits(mask int) int {
	data := 0b00<<3 | mask // level M = 00
	rem := data << 10
	for i := 14; i >= 10; i-- {
		if rem>>uint(i)&1 == 1 {
			rem ^= 0x537 << uint(i-10)
		}
	}
	return (data<<10 | rem) ^ 0x5412
}

func versionBits(v int) int {
	rem := v << 12
	for i := 17; i >= 12; i-- {
		if rem>>uint(i)&1 == 1 {
			rem ^= 0x1F25 << uint(i-12)
		}
	}
	return v<<12 | rem
}

func drawFormat(m Matrix, mask int) {
	size := len(m)
	f := formatBits(mask)
	bit := func(i int) bool { return f>>uint(i)&1 == 1 }
	for i := 0; i <= 5; i++ {
		m[i][8] = bit(i)
	}
	m[7][8], m[8][8], m[8][7] = bit(6), bit(7), bit(8)
	for i := 9; i < 15; i++ {
		m[8][14-i] = bit(i)
	}
	for i := 0; i < 8; i++ {
		m[8][size-1-i] = bit(i)
	}
	for i := 8; i < 15; i++ {
		m[size-15+i][8] = bit(i)
	}
	m[size-8][8] = true
}

func penalty(m Matrix) int {
	n := len(m)
	score := 0
	for _, horizontal := range []bool{true, false} {
		for a := 0; a < n; a++ {
			run := 1
			for b := 1; b < n; b++ {
				cur, prev := get(m, a, b, horizontal), get(m, a, b-1, horizontal)
				if cur == prev {
					run++
					if run == 5 {
						score += 3
					} else if run > 5 {
						score++
					}
				} else {
					run = 1
				}
			}
		}
	}
	for y := 0; y < n-1; y++ {
		for x := 0; x < n-1; x++ {
			if m[y][x] == m[y][x+1] && m[y][x] == m[y+1][x] && m[y][x] == m[y+1][x+1] {
				score += 3
			}
		}
	}
	pat := []bool{true, false, true, true, true, false, true, false, false, false, false}
	for _, horizontal := range []bool{true, false} {
		for a := 0; a < n; a++ {
			for b := 0; b+11 <= n; b++ {
				f1, f2 := true, true
				for k := 0; k < 11; k++ {
					v := get(m, a, b+k, horizontal)
					if v != pat[k] {
						f1 = false
					}
					if v != pat[10-k] {
						f2 = false
					}
				}
				if f1 || f2 {
					score += 40
				}
			}
		}
	}
	dark := 0
	for y := range m {
		for x := range m[y] {
			if m[y][x] {
				dark++
			}
		}
	}
	k := abs(dark*20-n*n*10) / (n * n)
	return score + k*10
}

func get(m Matrix, a, b int, horizontal bool) bool {
	if horizontal {
		return m[a][b]
	}
	return m[b][a]
}

func abs(a int) int {
	if a < 0 {
		return -a
	}
	return a
}

// ---------------------------------------------------------------- output

// Terminal renders the matrix with half-block characters (two module rows per text row) inside the 4-module quiet zone,
// dark on light, so it scans from a dark or a light terminal.
func (m Matrix) Terminal() string {
	n := len(m)
	at := func(x, y int) bool { return x >= 0 && y >= 0 && x < n && y < n && m[y][x] }
	var b strings.Builder
	for y := -4; y < n+4; y += 2 {
		for x := -4; x < n+4; x++ {
			top, bot := at(x, y), at(x, y+1)
			switch {
			case top && bot:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bot:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

// Inverted is Terminal with the colours swapped: for terminals with a dark background the light modules must be the filled ones.
func (m Matrix) Inverted() string {
	n := len(m)
	at := func(x, y int) bool { return x < 0 || y < 0 || x >= n || y >= n || !m[y][x] }
	var b strings.Builder
	for y := -4; y < n+4; y += 2 {
		for x := -4; x < n+4; x++ {
			top, bot := at(x, y), at(x, y+1)
			switch {
			case top && bot:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bot:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

// PNG renders the matrix at scale pixels per module with a 4-module quiet zone.
func (m Matrix) PNG(scale int) []byte {
	n := len(m)
	size := (n + 8) * scale
	img := image.NewGray(image.Rect(0, 0, size, size))
	for i := range img.Pix {
		img.Pix[i] = 0xFF
	}
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if !m[y][x] {
				continue
			}
			for dy := 0; dy < scale; dy++ {
				for dx := 0; dx < scale; dx++ {
					img.SetGray((x+4)*scale+dx, (y+4)*scale+dy, color.Gray{Y: 0})
				}
			}
		}
	}
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

// ANSI renders the matrix as black modules on a white quiet zone using explicit colours, so it scans from any terminal theme.
func (m Matrix) ANSI() string {
	n := len(m)
	at := func(x, y int) bool { return x >= 0 && y >= 0 && x < n && y < n && m[y][x] }
	var b strings.Builder
	for y := -4; y < n+4; y += 2 {
		for x := -4; x < n+4; x++ {
			fg, bg := "97", "107" // white
			if at(x, y) {
				fg = "30"
			}
			if at(x, y+1) {
				bg = "40"
			}
			b.WriteString("\x1b[" + fg + ";" + bg + "m▀")
		}
		b.WriteString("\x1b[0m\n")
	}
	return b.String()
}
