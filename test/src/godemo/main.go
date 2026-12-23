// Test program for UndefinedTypeFixer: parses a small log-like text, keeps records, and reports.
// Many small non-inlined functions with varied parameter and return types, built with DWARF for scoring.
package main

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
)

type Level int

const (
	Debug Level = iota
	Info
	Warn
	Error
)

type Entry struct {
	Time    uint64
	Level   Level
	Source  string
	Message string
	Code    *uint32
	Weight  float64
}

type Stats struct {
	PerLevel  [4]uint32
	PerSource map[string]uint32
	Bytes     int
	First     uint64
	Last      uint64
	mu        sync.Mutex
}

type Sink interface {
	Accept(e *Entry) bool
	Name() string
	Count() int
}

type LevelFilter struct {
	Min  Level
	Kept []Entry
}

type Matcher struct {
	Needle []byte
	Hits   int
	Label  string
}

type Shared struct{ Seen *[]uint64 }

//go:noinline
func (f *LevelFilter) Accept(e *Entry) bool {
	if e.Level >= f.Min {
		f.Kept = append(f.Kept, *e)
		return true
	}
	return false
}
func (f *LevelFilter) Name() string { return "level" }
func (f *LevelFilter) Count() int   { return len(f.Kept) }

//go:noinline
func (m *Matcher) Accept(e *Entry) bool {
	if FindBytes([]byte(e.Message), m.Needle) >= 0 {
		m.Hits++
		return true
	}
	return false
}
func (m *Matcher) Name() string { return m.Label }
func (m *Matcher) Count() int   { return m.Hits }

//go:noinline
func (s Shared) Accept(e *Entry) bool {
	*s.Seen = append(*s.Seen, e.Time)
	return e.Time%2 == 0
}
func (s Shared) Name() string { return "shared" }
func (s Shared) Count() int   { return len(*s.Seen) }

func (l Level) String() string {
	return [...]string{"Debug", "Info", "Warn", "Error"}[l]
}

func (e *Entry) String() string {
	s := fmt.Sprintf("[%8d] %v %s: %s", e.Time, e.Level, e.Source, e.Message)
	if e.Code != nil {
		s += fmt.Sprintf(" (code %#x)", *e.Code)
	}
	return s
}

//go:noinline
func FindBytes(hay, needle []byte) int {
	if len(needle) == 0 || len(needle) > len(hay) {
		return -1
	}
	for i := 0; i+len(needle) <= len(hay); i++ {
		if string(hay[i:i+len(needle)]) == string(needle) {
			return i
		}
	}
	return -1
}

//go:noinline
func ParseLevel(s string) (Level, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug", "dbg":
		return Debug, true
	case "info":
		return Info, true
	case "warn", "warning":
		return Warn, true
	case "error", "err":
		return Error, true
	}
	return 0, false
}

//go:noinline
func ParseU64(s string, base int) (uint64, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(s), base, 64)
	if err != nil {
		return 0, fmt.Errorf("bad number %q: %w", s, err)
	}
	return v, nil
}

//go:noinline
func Checksum(data []byte, seed uint32) uint32 {
	h := seed ^ 0x811c9dc5
	for _, b := range data {
		h = (h ^ uint32(b)) * 0x01000193
	}
	return h
}

//go:noinline
func Scale(v float64, factor float32, clamp bool) float64 {
	r := v * float64(factor)
	if clamp {
		if r < 0 {
			return 0
		}
		if r > 100 {
			return 100
		}
	}
	return r
}

//go:noinline
func SmallMath(a int16, b uint8, c int64) int32 {
	return int32(a)*int32(b) - int32(c>>3)
}

var errNoField = errors.New("missing field")

//go:noinline
func ParseLine(line string) (*Entry, error) {
	parts := strings.SplitN(line, "|", 4)
	if len(parts) < 3 {
		return nil, errNoField
	}
	t, err := ParseU64(parts[0], 10)
	if err != nil {
		return nil, err
	}
	lvl, ok := ParseLevel(parts[1])
	if !ok {
		return nil, fmt.Errorf("bad level in %q", line)
	}
	rest := ""
	if len(parts) > 3 {
		rest = strings.TrimSpace(parts[3])
	}
	e := &Entry{Time: t, Level: lvl, Source: strings.TrimSpace(parts[2]), Message: rest}
	if i := strings.LastIndex(rest, "#"); i >= 0 {
		e.Message = strings.TrimSpace(rest[:i])
		if c, err := ParseU64(rest[i+1:], 16); err == nil {
			c32 := uint32(c)
			e.Code = &c32
		}
	}
	e.Weight = Scale(float64(len(e.Message)), 1.5, true)
	return e, nil
}

//go:noinline
func UpdateStats(st *Stats, e *Entry) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.PerLevel[e.Level]++
	st.PerSource[e.Source]++
	st.Bytes += len(e.Message)
	if st.First == 0 || e.Time < st.First {
		st.First = e.Time
	}
	if e.Time > st.Last {
		st.Last = e.Time
	}
}

type pair struct {
	Name  string
	Count uint32
}

//go:noinline
func TopSources(st *Stats, n int) []pair {
	v := make([]pair, 0, len(st.PerSource))
	for k, c := range st.PerSource {
		v = append(v, pair{k, c})
	}
	sort.Slice(v, func(i, j int) bool {
		if v[i].Count != v[j].Count {
			return v[i].Count > v[j].Count
		}
		return v[i].Name < v[j].Name
	})
	if len(v) > n {
		v = v[:n]
	}
	return v
}

//go:noinline
func GroupByLevel(entries []*Entry) map[Level][]*Entry {
	m := map[Level][]*Entry{}
	for _, e := range entries {
		m[e.Level] = append(m[e.Level], e)
	}
	return m
}

//go:noinline
func Render(entries []*Entry, width int) string {
	var b strings.Builder
	for _, e := range entries {
		s := e.String()
		if len(s) > width {
			b.WriteString(s[:width])
			b.WriteByte('~')
		} else {
			b.WriteString(s)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

//go:noinline
func Dispatch(sinks []Sink, e *Entry) int {
	n := 0
	for _, s := range sinks {
		if s.Accept(e) {
			n++
		}
	}
	return n
}

//go:noinline
func Wide(s string) []uint16 { return append(utf16.Encode([]rune(s)), 0) }

//go:noinline
func Hexdump(data []byte, cols int) string {
	var lines []string
	for i := 0; i < len(data); i += cols {
		end := i + cols
		if end > len(data) {
			end = len(data)
		}
		hex := make([]string, 0, cols)
		for _, b := range data[i:end] {
			hex = append(hex, fmt.Sprintf("%02x", b))
		}
		lines = append(lines, fmt.Sprintf("%08x  %s", i, strings.Join(hex, " ")))
	}
	return strings.Join(lines, "\n")
}

const sample = `100|info|net|connected to 10.0.0.5 #1f
105|debug|net|sent 512 bytes
110|warn|disk|low space on C: #e1
111|error|auth|login failed for admin #401
120|info|auth|login ok for user
130|ERR|net|reset by peer #68
131|warning|disk|retry write
140|info|ui|window opened
150|dbg|ui|repaint
160|bogus|ui|ignored line`

func main() {
	text := sample
	if len(os.Args) > 1 {
		if b, err := os.ReadFile(os.Args[1]); err == nil {
			text = string(b)
		}
	}
	var entries []*Entry
	var errs []error
	for _, line := range strings.Split(text, "\n") {
		if e, err := ParseLine(line); err == nil {
			entries = append(entries, e)
		} else {
			errs = append(errs, err)
		}
	}
	st := &Stats{PerSource: map[string]uint32{}}
	seen := []uint64{}
	sinks := []Sink{&LevelFilter{Min: Warn}, &Matcher{Needle: []byte("login"), Label: "login"}, Shared{&seen}}
	accepted := 0
	var wg sync.WaitGroup
	for _, e := range entries {
		wg.Add(1)
		go func(e *Entry) { defer wg.Done(); UpdateStats(st, e) }(e)
		accepted += Dispatch(sinks, e)
	}
	wg.Wait()
	fmt.Print(Render(entries, 60))
	groups := GroupByLevel(entries)
	for l := Debug; l <= Error; l++ {
		fmt.Printf("%v: %d\n", l, len(groups[l]))
	}
	for _, p := range TopSources(st, 3) {
		fmt.Println(p.Name, p.Count)
	}
	for _, s := range sinks {
		fmt.Println("sink", s.Name(), s.Count())
	}
	for _, e := range errs {
		fmt.Fprintln(os.Stderr, "error:", e)
	}
	var all []byte
	w := 0.0
	for _, e := range entries {
		all = append(all, e.Message...)
		w += e.Weight
	}
	if len(all) > 48 {
		fmt.Println(Hexdump(all[:48], 16))
	}
	fmt.Printf("sum %08x accepted %d span %d bytes %d seen %d w %v m %d wide %d\n",
		Checksum(all, 7), accepted, st.Last-st.First, st.Bytes, len(seen), w, SmallMath(-3, 200, 1<<20), len(Wide(entries[0].Source)))
}
