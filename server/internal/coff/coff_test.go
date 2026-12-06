package coff

// The parser in this package had no test.  It reads an object file that an
// implant is about to load into its own process, so a parser that is wrong in
// a quiet way is worse than one that refuses: the armory accepts a module
// because `coff.Parse` said it was fine, and the operator sees a description
// ("entry windbg_go, 2 symbols") built from fields that were never there.
//
// The objects below are built byte by byte in this file rather than checked in
// as fixtures, for one reason: a fixture is a blob nobody re-reads.  A builder
// says what every field means, so a test that fails is a test whose arithmetic
// can be checked against the specification by eye.
//
// The layout of a COFF object, which the builder follows:
//
//	header          20 bytes
//	section table   40 bytes each
//	raw data        pointed at by each section's PointerToRawData
//	relocations     pointed at by each section's PointerToRelocations
//	symbol table    18 bytes each, at PointerToSymbolTable
//	string table    follows the symbols; first 4 bytes are its size
//
// The two fields this package did not read at all are PointerToRelocations and
// NumberOfRelocations, and the two tests that matter most are about what it
// read instead.

import (
	"bytes"
	"encoding/binary"
	"math/rand"
	"strconv"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// A builder for COFF objects
// ---------------------------------------------------------------------------

// sym is a symbol as the builder wants it written.
type sym struct {
	name    string // 8 bytes or fewer goes inline, longer goes to the string table
	value   uint32
	section int16
	typ     uint16 // 0x20 is "function"
	aux     byte   // the number the symbol entry declares
	// The number actually written.  A well-formed object has them equal; a
	// test that wants the parser to refuse a lying object sets them apart.
	auxRecords byte
}

// reloc is a relocation as the builder wants it written.
type reloc struct {
	virtual uint32
	symbol  uint32
	typ     uint16
}

// object is a COFF object under construction.
type object struct {
	machine  uint16
	sections []section
	symbols  []sym
	strtab   []string // extra strings, appended after the symbols
}

type section struct {
	name        string
	virtualSize uint32
	virtualAddr uint32
	raw         []byte
	relocs      []reloc
	flags       uint32
}

// build lays the object out the way a linker would: every table after the
// data it describes, every pointer computed from the offset it actually
// landed at.  Nothing here is hand-counted.
func (o object) build() []byte {
	const headerSize = 20
	const sectionEntry = 40
	const symbolEntry = 18

	headerLen := headerSize + sectionEntry*len(o.sections)

	// Where each section's raw data lands, then its relocations.
	rawAt := make([]uint32, len(o.sections))
	relocAt := make([]uint32, len(o.sections))
	at := uint32(headerLen)
	for i, s := range o.sections {
		if len(s.raw) > 0 {
			rawAt[i] = at
			at += uint32(len(s.raw))
		}
	}
	for i, s := range o.sections {
		if len(s.relocs) > 0 {
			relocAt[i] = at
			at += uint32(10 * len(s.relocs))
		}
	}

	// The string table starts with its own size, so it is written after the
	// symbols and its offset is patched in at the end.
	symbolAt := at
	symbolCount := 0
	for _, s := range o.symbols {
		symbolCount += 1 + int(s.aux)
	}

	var out bytes.Buffer
	hdr := make([]byte, headerSize)
	binary.LittleEndian.PutUint16(hdr[0:2], o.machine)
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(o.sections)))
	binary.LittleEndian.PutUint32(hdr[8:12], symbolAt)
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(symbolCount))
	out.Write(hdr)

	for i, s := range o.sections {
		entry := make([]byte, sectionEntry)
		copy(entry[0:8], s.name)
		binary.LittleEndian.PutUint32(entry[8:12], s.virtualSize)
		binary.LittleEndian.PutUint32(entry[12:16], s.virtualAddr)
		binary.LittleEndian.PutUint32(entry[16:20], uint32(len(s.raw)))
		binary.LittleEndian.PutUint32(entry[20:24], rawAt[i])
		binary.LittleEndian.PutUint32(entry[24:28], relocAt[i])
		binary.LittleEndian.PutUint16(entry[32:34], uint16(len(s.relocs)))
		binary.LittleEndian.PutUint32(entry[36:40], s.flags)
		out.Write(entry)
	}

	for _, s := range o.sections {
		out.Write(s.raw)
	}
	for _, s := range o.sections {
		for _, r := range s.relocs {
			entry := make([]byte, 10)
			binary.LittleEndian.PutUint32(entry[0:4], r.virtual)
			binary.LittleEndian.PutUint32(entry[4:8], r.symbol)
			binary.LittleEndian.PutUint16(entry[8:10], r.typ)
			out.Write(entry)
		}
	}

	// The symbol table, then the string table it points into.
	// Every name longer than eight bytes goes into the string table, and the
	// symbol entry holds four zero bytes and the offset instead.  This is the
	// rule the parser has to follow, so the builder writes it the same way.
	var strs []byte
	strIndex := map[string]uint32{}
	addString := func(name string) {
		if _, seen := strIndex[name]; seen {
			return
		}
		strIndex[name] = uint32(len(strs)) + 4 // +4: the size field
		strs = append(strs, name...)
		strs = append(strs, 0)
	}
	for _, s := range o.symbols {
		if len(s.name) > 8 {
			addString(s.name)
		}
	}
	for _, name := range o.strtab {
		if len(name) > 8 {
			addString(name)
		}
	}
	for _, s := range o.symbols {
		entry := make([]byte, symbolEntry)
		if idx, ok := strIndex[s.name]; ok {
			binary.LittleEndian.PutUint32(entry[0:4], 0)
			binary.LittleEndian.PutUint32(entry[4:8], idx)
		} else {
			copy(entry[0:8], s.name)
		}
		binary.LittleEndian.PutUint32(entry[8:12], s.value)
		binary.LittleEndian.PutUint16(entry[12:14], uint16(s.section))
		binary.LittleEndian.PutUint16(entry[14:16], s.typ)
		entry[17] = s.aux
		out.Write(entry)
		for a := 0; a < int(s.auxRecords); a++ {
			out.Write(make([]byte, symbolEntry))
		}
	}
	size := make([]byte, 4)
	binary.LittleEndian.PutUint32(size, uint32(len(strs)+4))
	out.Write(size)
	out.Write(strs)
	return out.Bytes()
}

// bof is the shape of a Beacon Object File: an executable section, a data
// section, a relocation between them, and an exported entry point.
func bof() object {
	return object{
		machine: MachineAMD64,
		sections: []section{
			{
				name: ".text", virtualSize: 16, virtualAddr: 0x1000,
				raw:    []byte{0x90, 0x90, 0x90, 0x90, 0xC3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
				flags:  SectionMemRead | SectionMemExecute,
				relocs: []reloc{{virtual: 0x0C, symbol: 1, typ: RelocAMD64Addr64}},
			},
			{
				name: ".data", virtualSize: 8, virtualAddr: 0x2000,
				raw:   []byte{1, 2, 3, 4, 0, 0, 0, 0},
				flags: SectionMemRead | SectionMemWrite,
			},
		},
		symbols: []sym{
			{name: "g_beacon", value: 0, section: 1, typ: 0x20}, // a function in .text
			{name: "g_state", value: 0, section: 2, typ: 0x00},  // data in .data
			{name: "KERNEL32$CreateFileA", value: 0, section: 0, typ: 0x00},
		},
	}
}

// ---------------------------------------------------------------------------
// The header
// ---------------------------------------------------------------------------

// TestAWellFormedObjectParses is the floor: everything else in this file
// assumes the ordinary object parses at all.
func TestAWellFormedObjectParses(t *testing.T) {
	obj, err := Parse(bof().build())
	if err != nil {
		t.Fatalf("a well-formed object was refused: %v", err)
	}
	if obj.Machine != MachineAMD64 {
		t.Errorf("machine: want amd64, got %s", MachineName(obj.Machine))
	}
	if len(obj.Sections) != 2 {
		t.Fatalf("want 2 sections, got %d", len(obj.Sections))
	}
	if obj.Sections[0].Name != ".text" || obj.Sections[1].Name != ".data" {
		t.Errorf("section names: %q, %q", obj.Sections[0].Name, obj.Sections[1].Name)
	}
	if obj.Sections[0].Characteristics&SectionMemExecute == 0 {
		t.Error(".text is not marked executable")
	}
	if obj.Sections[1].Characteristics&SectionMemWrite == 0 {
		t.Error(".data is not marked writable")
	}
}

// TestEveryMachineTheLoaderUnderstandsAndNothingElse.
func TestEveryMachineTheLoaderUnderstandsAndNothingElse(t *testing.T) {
	for _, machine := range []uint16{MachineI386, MachineAMD64, MachineARM64} {
		o := bof()
		o.machine = machine
		parsed, err := Parse(o.build())
		if err != nil {
			t.Fatalf("%s: %v", MachineName(machine), err)
		}
		if parsed.Machine != machine {
			t.Errorf("want %s, got %s", MachineName(machine), MachineName(parsed.Machine))
		}
	}
	o := bof()
	o.machine = 0x1234
	if _, err := Parse(o.build()); err == nil {
		t.Fatal("an unknown machine type was accepted")
	}
}

// TestAPEImageIsNamedAsOne: a blob that starts with MZ is a Windows
// executable, and saying so is more useful than "unknown machine 0x5a4d".
func TestAPEImageIsNamedAsOne(t *testing.T) {
	blob := make([]byte, 64)
	copy(blob, "MZ")
	_, err := Parse(blob)
	if err == nil {
		t.Fatal("a PE image was accepted as an object")
	}
	if !strings.Contains(err.Error(), "PE image") {
		t.Fatalf("the error does not name what it actually is: %v", err)
	}
}

// TestATruncatedOrOversizedObjectIsRefusedBeforeAnythingElseIsRead.
func TestATruncatedOrOversizedObjectIsRefusedBeforeAnythingElseIsRead(t *testing.T) {
	if _, err := Parse(make([]byte, 19)); err == nil {
		t.Fatal("a 19-byte header was accepted")
	}
	if _, err := Parse(make([]byte, MaxObjectSize+1)); err == nil {
		t.Fatal("an object over the cap was accepted")
	}
}

// TestAnImplausibleSectionCountIsRefused: the count is a uint16, so a hostile
// object can claim 65535 sections in 20 bytes.
func TestAnImplausibleSectionCountIsRefused(t *testing.T) {
	blob := make([]byte, 20)
	binary.LittleEndian.PutUint16(blob[0:2], MachineAMD64)
	binary.LittleEndian.PutUint16(blob[2:4], 0)
	if _, err := Parse(blob); err == nil {
		t.Fatal("an object with no sections was accepted")
	}
	binary.LittleEndian.PutUint16(blob[2:4], 0xFFFF)
	if _, err := Parse(blob); err == nil {
		t.Fatal("an object claiming 65535 sections was accepted")
	}
}

// TestASectionTableThatRunsPastTheFileIsRefused.
func TestASectionTableThatRunsPastTheFileIsRefused(t *testing.T) {
	blob := bof().build()
	// Claim two sections in a file that only holds the header plus one.
	short := append([]byte(nil), blob[:20+40]...)
	binary.LittleEndian.PutUint16(short[2:4], 2)
	if _, err := Parse(short); err == nil {
		t.Fatal("a truncated section table was accepted")
	}
}

// TestASectionWhoseDataRunsPastTheFileIsRefused.
func TestASectionWhoseDataRunsPastTheFileIsRefused(t *testing.T) {
	blob := bof().build()
	// The first section entry starts at 20; SizeOfRawData is at +16 and
	// PointerToRawData at +20.
	binary.LittleEndian.PutUint32(blob[20+16:20+20], 1<<30)
	if _, err := Parse(blob); err == nil {
		t.Fatal("a section claiming a gigabyte of raw data was accepted")
	}
}

// ---------------------------------------------------------------------------
// Symbols -- the part that was wrong
// ---------------------------------------------------------------------------

// TestAShortSymbolNameIsReadFromItsOwnBytes.
//
// The name of a COFF symbol is either eight bytes in the entry itself or, when
// those eight bytes are all zero, an offset into the string table.  This
// parser had the rule inverted: it read the first four bytes as a *number* and
// treated any non-zero value as an offset into the string table.  For a short
// name that number is the first four characters ("g_be" is 0x65625f67), which
// pointed past the end of the file, and the name came back empty -- so every
// short symbol in every object was nameless, and `Exports()` and `Entry()`
// had nothing to work with.
func TestAShortSymbolNameIsReadFromItsOwnBytes(t *testing.T) {
	obj, err := Parse(bof().build())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(obj.Symbols) == 0 {
		t.Fatal("the symbol table is empty")
	}
	got := obj.Symbols[0].Name
	if got != "g_beacon" {
		t.Fatalf("the first symbol is named %q, want %q", got, "g_beacon")
	}
}

// TestALongSymbolNameIsReadFromTheStringTable is the other arm of the same
// rule, and the one the inverted check accidentally got right for the wrong
// reason.  A name longer than eight bytes is stored as four zero bytes and an
// offset; the parser has to follow the offset.
func TestALongSymbolNameIsReadFromTheStringTable(t *testing.T) {
	o := bof()
	o.symbols = []sym{
		{name: "KERNEL32$CreateFileA", value: 0, section: 0, typ: 0x00},
		{name: "a_really_long_internal_name", value: 4, section: 1, typ: 0x20},
	}
	obj, err := Parse(o.build())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if obj.Symbols[0].Name != "KERNEL32$CreateFileA" {
		t.Fatalf("symbol 0 is %q", obj.Symbols[0].Name)
	}
	if obj.Symbols[1].Name != "a_really_long_internal_name" {
		t.Fatalf("symbol 1 is %q", obj.Symbols[1].Name)
	}
}

// TestAnAuxiliaryRecordIsSkippedNotReadAsASymbol.
//
// Every symbol may be followed by auxiliary records that carry debug
// information.  They are counted by the symbol before them, and a parser that
// does not skip them reads their bytes as a symbol: a nameless, section-less
// entry with a garbage type, which is exactly the sort of thing that makes a
// description lie.
func TestAnAuxiliaryRecordIsSkippedNotReadAsASymbol(t *testing.T) {
	o := bof()
	o.symbols = []sym{
		{name: "with_aux", value: 0, section: 1, typ: 0x20, aux: 2, auxRecords: 2},
		{name: "after_aux", value: 8, section: 1, typ: 0x20},
	}
	obj, err := Parse(o.build())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(obj.Symbols) != 2 {
		t.Fatalf("the auxiliary records became symbols: %d symbols parsed from 2", len(obj.Symbols))
	}
	if obj.Symbols[1].Name != "after_aux" {
		t.Fatalf("the symbol after the auxiliary records is %q", obj.Symbols[1].Name)
	}
}

// TestASymbolNameThatPointsPastTheStringTableIsEmptyNotGarbage.  A malformed
// name offset must not read into whatever follows in the file.
func TestASymbolNameThatPointsPastTheStringTableIsEmptyNotGarbage(t *testing.T) {
	o := bof()
	o.symbols = []sym{{name: "a_name_that_is_long", value: 0, section: 1, typ: 0x20}}
	blob := o.build()
	// The symbol table starts at the offset in the header; the name offset
	// is the second four bytes of the first symbol entry.
	table := binary.LittleEndian.Uint32(blob[8:12])
	binary.LittleEndian.PutUint32(blob[table+4:table+8], 0xFFFFFF)
	obj, err := Parse(blob)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(obj.Symbols) != 1 {
		t.Fatalf("want one symbol, got %d", len(obj.Symbols))
	}
	if obj.Symbols[0].Name != "" {
		t.Fatalf("a name outside the string table came back as %q", obj.Symbols[0].Name)
	}
}

// TestATruncatedSymbolTableIsRefused.
func TestATruncatedSymbolTableIsRefused(t *testing.T) {
	blob := bof().build()
	binary.LittleEndian.PutUint32(blob[12:16], 100000) // symbol count
	if _, err := Parse(blob); err == nil {
		t.Fatal("a symbol table larger than the file was accepted")
	}
}

// TestTooManySymbolsIsRefusedByTheCap: MaxSymbols exists so a hostile object
// cannot make the parser allocate without bound.
func TestTooManySymbolsIsRefusedByTheCap(t *testing.T) {
	o := bof()
	o.symbols = nil
	for i := 0; i < MaxSymbols+1; i++ {
		o.symbols = append(o.symbols, sym{name: "s", section: 1})
	}
	if _, err := Parse(o.build()); err == nil {
		t.Fatal("an object over the symbol cap was accepted")
	}
}

// ---------------------------------------------------------------------------
// Relocations -- the part that was wrong
// ---------------------------------------------------------------------------

// TestARelocationIsReadFromWhereItsSectionSays.
//
// This parser never read `PointerToRelocations` or `NumberOfRelocations` at
// all: it started at the string table and walked forward ten bytes at a time
// until it met three zero words.  The string table begins with its own size,
// so the "relocations" it reported were the string table read as relocations
// -- a count and a list that had nothing to do with the object.
func TestARelocationIsReadFromWhereItsSectionSays(t *testing.T) {
	obj, err := Parse(bof().build())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(obj.Relocations) != 1 {
		t.Fatalf("the object has one relocation and %d were read", len(obj.Relocations))
	}
	got := obj.Relocations[0]
	if got.SymbolIndex != 1 {
		t.Errorf("symbol index: want 1, got %d", got.SymbolIndex)
	}
	if got.Type != RelocAMD64Addr64 {
		t.Errorf("type: want 0x%04x, got 0x%04x", RelocAMD64Addr64, got.Type)
	}
	if got.VirtualAddress != 0x0C {
		t.Errorf("virtual address: want 0x0c, got 0x%x", got.VirtualAddress)
	}
}

// TestRelocationsOfTwoSectionsAreBothRead: one section's relocations are not
// the object's, and the second section's are not lost.
func TestRelocationsOfTwoSectionsAreBothRead(t *testing.T) {
	o := bof()
	o.sections[1].relocs = []reloc{
		{virtual: 0x00, symbol: 2, typ: RelocAMD64Addr32NB},
		{virtual: 0x04, symbol: 0, typ: RelocAMD64Absolute},
	}
	obj, err := Parse(o.build())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(obj.Relocations) != 3 {
		t.Fatalf("want 3 relocations, got %d", len(obj.Relocations))
	}
}

// TestASectionThatClaimsRelocationsItDoesNotHaveIsRefused.  The count is the
// part that has to be checked against the file, because it is the part that
// decides how far the parser reads.
func TestASectionThatClaimsRelocationsItDoesNotHaveIsRefused(t *testing.T) {
	o := bof()
	o.sections[0].relocs = []reloc{{virtual: 0, symbol: 0, typ: 0}}
	blob := o.build()
	// NumberOfRelocations of the first section is at 20 + 32.
	binary.LittleEndian.PutUint16(blob[20+32:20+34], 0xFFFF)
	if _, err := Parse(blob); err == nil {
		t.Fatal("a section claiming 65535 relocations was accepted")
	}
}

// ---------------------------------------------------------------------------
// The three questions the rest of the server asks
// ---------------------------------------------------------------------------

// TestTheEntryPointIsTheOneTheLoaderWouldCall.
func TestTheEntryPointIsTheOneTheLoaderWouldCall(t *testing.T) {
	cases := []struct {
		names []string
		want  string
		ok    bool
	}{
		{[]string{"go", "other"}, "go", true},
		{[]string{"main"}, "main", true},
		{[]string{"DllMain"}, "DllMain", true},
		{[]string{"first", "second"}, "first", true},
		{[]string{"data_only"}, "data_only", true}, // fallback, still a name
	}
	for _, tc := range cases {
		o := object{machine: MachineAMD64, sections: []section{
			{name: ".text", virtualSize: 16, raw: make([]byte, 16),
				flags: SectionMemRead | SectionMemExecute},
		}}
		for _, name := range tc.names {
			o.symbols = append(o.symbols, sym{name: name, section: 1, typ: 0x20})
		}
		obj, err := Parse(o.build())
		if err != nil {
			t.Fatalf("%v: %v", tc.names, err)
		}
		entry, ok := obj.Entry()
		if ok != tc.ok {
			t.Errorf("%v: found=%v, want %v", tc.names, ok, tc.ok)
			continue
		}
		if got := entry.Name; got != tc.want {
			t.Errorf("%v: entry %q, want %q", tc.names, got, tc.want)
		}
	}
}

// TestASymbolWithNoSectionIsNotAnEntryAndNotAnExport.  Section number zero
// means "undefined" and -1 means "absolute": neither is code in this object.
func TestASymbolWithNoSectionIsNotAnEntryAndNotAnExport(t *testing.T) {
	o := bof()
	o.symbols = []sym{
		{name: "KERNEL32$CreateFileA", section: 0, typ: 0x20},
		{name: "a_constant", section: -1, typ: 0x00},
		{name: "real_code", section: 1, typ: 0x20},
	}
	obj, err := Parse(o.build())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, name := range obj.Exports() {
		if name == "KERNEL32$CreateFileA" || name == "a_constant" {
			t.Errorf("%q is not defined in this object, but it was exported", name)
		}
	}
	entry, ok := obj.Entry()
	if !ok || entry.Name != "real_code" {
		t.Fatalf("entry is %q (found=%v), want real_code", entry.Name, ok)
	}
}

// TestExecutableNeedsBothAnExecutableAndAWritableSection.
//
// The flag is the server's one-word answer to "does this module patch itself",
// and it is used in an operator-facing description.  A section that is
// writable but not executable is data; one that is executable but not
// writable is code that does not patch itself.
func TestExecutableNeedsBothAnExecutableAndAWritableSection(t *testing.T) {
	cases := []struct {
		name  string
		flags []uint32
		want  bool
	}{
		{"executable and writable", []uint32{SectionMemExecute, SectionMemWrite}, true},
		{"one section, both", []uint32{SectionMemExecute | SectionMemWrite}, true},
		{"executable only", []uint32{SectionMemExecute}, false},
		{"writable only", []uint32{SectionMemWrite}, false},
		{"read only", []uint32{SectionMemRead}, false},
	}
	for _, tc := range cases {
		o := object{machine: MachineAMD64}
		for i, flags := range tc.flags {
			o.sections = append(o.sections, section{
				name: ".s", raw: []byte{0}, flags: flags, virtualAddr: uint32(i * 0x1000),
			})
		}
		obj, err := Parse(o.build())
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := obj.Executable(); got != tc.want {
			t.Errorf("%s: Executable()=%v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestTheDescriptionNamesWhatIsActuallyThere.  The string is shown to an
// operator before a module runs, so it has to be built from parsed fields and
// not from the file's claims.
func TestTheDescriptionNamesWhatIsActuallyThere(t *testing.T) {
	o := bof()
	o.symbols[0].name = "go"
	obj, err := Parse(o.build())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	text := obj.Describe()
	for _, want := range []string{"coff amd64", "2 section", "3 symbol", "1 relocation", "entry go"} {
		if !strings.Contains(text, want) {
			t.Errorf("Describe() is %q, which does not say %q", text, want)
		}
	}
}

// TestDescribeOfSomethingUnreadableSaysSo: it is used in an operator-facing
// path, so it must not return an empty string or panic.
func TestDescribeOfSomethingUnreadableSaysSo(t *testing.T) {
	text := Describe([]byte("MZ not an object"))
	if !strings.Contains(text, "unreadable") {
		t.Fatalf("Describe of a PE image is %q", text)
	}
}

// ---------------------------------------------------------------------------
// The hostile input
// ---------------------------------------------------------------------------

// TestNoInputMakesTheParserPanic.
//
// A parser is the one place where a panic is a denial of service: the server
// parses a blob before it hands the blob to an implant, and the armory reads
// objects that arrived from a mirror.  This walks a few thousand mutations of
// a valid object -- every byte flipped, every field widened, every table
// pointer moved -- and a random corpus on top.  A panic fails the test; an
// error is the answer.
func TestNoInputMakesTheParserPanic(t *testing.T) {
	valid := bof().build()

	check := func(blob []byte, what string) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("%s panicked: %v", what, r)
			}
		}()
		_, _ = Parse(blob)
	}

	for i := 0; i < len(valid); i++ {
		for _, mask := range []byte{0x01, 0x80, 0xFF} {
			mutated := append([]byte(nil), valid...)
			mutated[i] ^= mask
			check(mutated, "a mutated object")
		}
	}
	for _, cut := range []int{0, 1, 19, 20, 21, 59, 60, 61, len(valid) / 2, len(valid) - 1} {
		check(valid[:cut], "a truncated object")
	}
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 500; i++ {
		blob := make([]byte, rng.Intn(256))
		_, _ = rng.Read(blob)
		if len(blob) >= 2 {
			binary.LittleEndian.PutUint16(blob[0:2], MachineAMD64)
		}
		check(blob, "a random object")
	}
}

// TestASymbolThatClaimsMoreAuxiliaryRecordsThanTheTableHoldsIsRefused.
//
// Auxiliary records are counted in NumberOfSymbols, so a symbol near the end
// that claims them is claiming a table that is not there.  The parser used to
// stop quietly at the end of the table, which is the failure mode that looks
// like success: the caller gets whatever was read before the file started
// lying.
func TestASymbolThatClaimsMoreAuxiliaryRecordsThanTheTableHoldsIsRefused(t *testing.T) {
	o := bof()
	o.symbols = []sym{
		{name: "last_sym", section: 1, typ: 0x20, aux: 5, auxRecords: 0},
	}
	if _, err := Parse(o.build()); err == nil {
		t.Fatal("a symbol claiming five auxiliary records in a one-record table was accepted")
	}
}

// TestALongSectionNameIsReadAsAnOffset.  The name bytes of a section are
// either the name itself or "/" and a decimal offset into the string table.
// The parser treated any name whose first byte was not zero as an offset,
// which is every name that begins with a "." -- so ".text" came back as
// "/2019914798", the four characters ".tex" read as a number.
func TestALongSectionNameIsReadAsAnOffset(t *testing.T) {
	o := object{
		machine: MachineAMD64,
		sections: []section{{
			name: ".text", virtualSize: 4, raw: []byte{0x90, 0x90, 0x90, 0xC3},
			flags: SectionMemRead | SectionMemExecute,
		}},
	}
	obj, err := Parse(o.build())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := obj.Sections[0].Name; got != ".text" {
		t.Fatalf("the section is named %q, want \".text\"", got)
	}
	// A name that really is an offset keeps its "/N" form: the string table
	// resolution is the loader's job, and inventing a name here would hide
	// that the object depends on one.  The offset is written with
	// strconv, because COFF stores the digits of the decimal offset in the
	// name bytes and not the number four.
	o.sections[0].name = "/" + strconv.Itoa(4)
	obj, err = Parse(o.build())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := obj.Sections[0].Name; got != "/4" {
		t.Fatalf("a long name came back as %q, want \"/4\"", got)
	}
}
