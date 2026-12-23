// gotruth <exe>: reads the DWARF of a Go Windows program and prints, for every function, where each machine
// word of its arguments and results lives under Go's calling convention, with its type in the form of
// test/scripts/UndefTestDump.java (class:size:target:name). amd64: ABIInternal registers; 386: stack (ABI0).
//
//	A <entry hex> <name> <location> <type>    an argument word     (location RAX..R11, X0..X14 or S<stack offset>)
//	R <entry hex> <name> <location> <type>    a result word
//	N <entry hex> <name> <why>                not judged (assembly, no DWARF parameters)
package main

import (
	"debug/dwarf"
	"debug/pe"
	"fmt"
	"os"
	"sort"
	"strings"
)

var intRegs = []string{"RAX", "RBX", "RCX", "RDI", "RSI", "R8", "R9", "R10", "R11"}

const floatRegs = 15

type word struct {
	off  int64 // offset within the argument
	size int64
	kind string // class:size:target:name
	flt  bool
}

type reader struct {
	d     *dwarf.Data
	ptr   int64
	cache map[dwarf.Offset]dwarf.Type
}

func strip(t dwarf.Type) dwarf.Type {
	for {
		switch x := t.(type) {
		case *dwarf.TypedefType:
			t = x.Type
		case *dwarf.QualType:
			t = x.Type
		default:
			return t
		}
	}
}

func name(t dwarf.Type) string {
	if t == nil {
		return "void"
	}
	n := t.String()
	if n == "" {
		n = "?"
	}
	return strings.ReplaceAll(n, " ", "_")
}

// pointee class as UndefTestDump.pointee gives it.
func pointee(t dwarf.Type) string {
	t = strip(t)
	switch x := t.(type) {
	case nil, *dwarf.VoidType, *dwarf.UnspecifiedType:
		return "void"
	case *dwarf.PtrType:
		return "ptr"
	case *dwarf.StructType, *dwarf.ArrayType:
		return "comp"
	case *dwarf.FuncType:
		return "code"
	case *dwarf.FloatType:
		return fmt.Sprintf("float%d", x.Size())
	default:
		if t.Size() <= 0 {
			return "void"
		}
		return fmt.Sprintf("int%d", t.Size())
	}
}

func (r *reader) kind(t dwarf.Type) (string, bool) {
	s := strip(t)
	switch x := s.(type) {
	case *dwarf.PtrType:
		n := name(t)
		if st, ok := strip(x.Type).(*dwarf.StructType); ok {
			n = st.StructName // the structure's own name, as UndefTestDump.name does
		}
		return fmt.Sprintf("ptr:%d:%s:%s", r.ptr, pointee(x.Type), n), false
	case *dwarf.FuncType:
		return fmt.Sprintf("ptr:%d:code:%s", r.ptr, name(t)), false
	case *dwarf.FloatType:
		return fmt.Sprintf("float:%d::%s", x.Size(), name(t)), true
	case *dwarf.BoolType, *dwarf.IntType, *dwarf.UintType, *dwarf.CharType, *dwarf.UcharType, *dwarf.AddrType:
		return fmt.Sprintf("int:%d::%s", s.Size(), name(t)), false
	}
	return fmt.Sprintf("int:%d::%s", s.Size(), name(t)), false
}

// words flattens a type into the machine words Go's register assignment sees. ok=false: needs the stack.
func (r *reader) words(t dwarf.Type, off int64, out *[]word) bool {
	s := strip(t)
	switch x := s.(type) {
	case *dwarf.StructType:
		for _, f := range x.Field {
			if f.BitSize != 0 {
				return false
			}
			if !r.words(f.Type, off+f.ByteOffset, out) {
				return false
			}
		}
		return true
	case *dwarf.ArrayType:
		switch x.Count {
		case 0:
			return true
		case 1:
			return r.words(x.Type, off, out)
		}
		return false
	case *dwarf.ComplexType:
		h := x.Size() / 2
		k := fmt.Sprintf("float:%d::float%d", h, h*8)
		*out = append(*out, word{off, h, k, true}, word{off + h, h, k, true})
		return true
	}
	if s == nil || s.Size() == 0 {
		return true
	}
	k, f := r.kind(t)
	*out = append(*out, word{off, s.Size(), k, f})
	return true
}

type param struct {
	name   string
	typ    dwarf.Type
	result bool
}

func align(n, a int64) int64 {
	if a <= 1 {
		return n
	}
	return (n + a - 1) / a * a
}

func alignOf(t dwarf.Type, ptr int64) int64 {
	s := strip(t)
	switch x := s.(type) {
	case *dwarf.StructType:
		a := int64(1)
		for _, f := range x.Field {
			a = max(a, alignOf(f.Type, ptr))
		}
		return a
	case *dwarf.ArrayType:
		return alignOf(x.Type, ptr)
	case *dwarf.ComplexType:
		return min(x.Size()/2, ptr)
	}
	if s == nil {
		return 1
	}
	return max(1, min(s.Size(), ptr))
}

func size(t dwarf.Type) int64 {
	if t == nil {
		return 0
	}
	return max(0, strip(t).Size())
}

type loc struct {
	where string
	w     word
}

// assign lays out one list (arguments or results) under ABIInternal (amd64) or on the stack (386).
// stack is the next free stack offset, shared by arguments and results.
func (r *reader) assign(ps []param, regs bool, stack *int64) []loc {
	var out []loc
	ni, nf := 0, 0
	for _, p := range ps {
		var ws []word
		ok := r.words(p.typ, 0, &ws)
		if regs && ok {
			ci, cf := 0, 0
			for _, w := range ws {
				if w.flt {
					cf++
				} else {
					ci++
				}
			}
			if ni+ci <= len(intRegs) && nf+cf <= floatRegs {
				for _, w := range ws {
					if w.flt {
						out = append(out, loc{fmt.Sprintf("X%d", nf), w})
						nf++
					} else {
						out = append(out, loc{intRegs[ni], w})
						ni++
					}
				}
				continue
			}
		}
		// on the stack, at the argument's alignment
		*stack = align(*stack, alignOf(p.typ, r.ptr))
		if !ok {
			ws = nil
			r.words(p.typ, 0, &ws) // partial is fine for naming the words that are scalars
		}
		for _, w := range ws {
			out = append(out, loc{fmt.Sprintf("S%x", *stack+w.off), w})
		}
		*stack += size(p.typ)
	}
	*stack = align(*stack, r.ptr)
	return out
}

func main() {
	f, err := pe.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	d, err := f.DWARF()
	if err != nil {
		panic(err)
	}
	r := &reader{d: d, ptr: 8}
	if f.Machine == pe.IMAGE_FILE_MACHINE_I386 {
		r.ptr = 4
	}
	regs := r.ptr == 8
	base := uint64(0)
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		base = h.ImageBase
	case *pe.OptionalHeader32:
		base = uint64(h.ImageBase)
	}
	_ = base
	type fn struct {
		pc   uint64
		name string
		ps   []param
		ext  bool
	}
	var fns []fn
	rd := d.Reader()
	var cur *fn
	for {
		e, err := rd.Next()
		if err != nil {
			panic(err)
		}
		if e == nil {
			break
		}
		switch e.Tag {
		case dwarf.TagSubprogram:
			cur = nil
			pc, ok := e.Val(dwarf.AttrLowpc).(uint64)
			if !ok || !e.Children {
				if ok {
					n, _ := e.Val(dwarf.AttrName).(string)
					fns = append(fns, fn{pc: pc, name: n})
				}
				if e.Children {
					rd.SkipChildren()
				}
				continue
			}
			n, _ := e.Val(dwarf.AttrName).(string)
			if n == "" {
				if ao, ok := e.Val(dwarf.AttrAbstractOrigin).(dwarf.Offset); ok {
					ar := d.Reader()
					ar.Seek(ao)
					if a, _ := ar.Next(); a != nil {
						n, _ = a.Val(dwarf.AttrName).(string)
					}
				}
			}
			fns = append(fns, fn{pc: pc, name: n})
			cur = &fns[len(fns)-1]
		case dwarf.TagFormalParameter:
			if cur == nil {
				continue
			}
			pe := e
			if ao, ok := e.Val(dwarf.AttrAbstractOrigin).(dwarf.Offset); ok {
				ar := d.Reader()
				ar.Seek(ao)
				if a, _ := ar.Next(); a != nil {
					pe = a
				}
			}
			n, _ := pe.Val(dwarf.AttrName).(string)
			res, _ := pe.Val(dwarf.AttrVarParam).(bool)
			if v, ok := e.Val(dwarf.AttrVarParam).(bool); ok {
				res = v
			}
			to, ok := pe.Val(dwarf.AttrType).(dwarf.Offset)
			if !ok {
				continue
			}
			t, err := d.Type(to)
			if err != nil {
				continue
			}
			cur.ps = append(cur.ps, param{n, t, res})
			cur.ext = true
		case dwarf.TagInlinedSubroutine, dwarf.TagLexDwarfBlock:
			// their parameters belong to the inlined function, not to cur
			if e.Children {
				rd.SkipChildren()
			}
		case dwarf.TagCompileUnit:
			cur = nil
		default:
			if e.Tag == 0 {
				continue
			}
		}
	}
	sort.Slice(fns, func(i, j int) bool { return fns[i].pc < fns[j].pc })
	w := os.Stdout
	for _, x := range fns {
		nm := strings.ReplaceAll(x.name, " ", "_")
		if !x.ext {
			fmt.Fprintf(w, "N %x %s noparams\n", x.pc, nm)
			continue
		}
		var args, res []param
		for _, p := range x.ps {
			if p.result {
				res = append(res, p)
			} else {
				args = append(args, p)
			}
		}
		stack := int64(0)
		for _, l := range r.assign(args, regs, &stack) {
			fmt.Fprintf(w, "A %x %s %s %s\n", x.pc, nm, l.where, l.w.kind)
		}
		if !regs {
			// ABI0: results follow the arguments on the stack
		} else {
			stack = align(stack, r.ptr)
		}
		for _, l := range r.assign(res, regs, &stack) {
			fmt.Fprintf(w, "R %x %s %s %s\n", x.pc, nm, l.where, l.w.kind)
		}
		if len(args)+len(res) == 0 {
			fmt.Fprintf(w, "N %x %s void\n", x.pc, nm)
		}
	}
}
