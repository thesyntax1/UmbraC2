package artifact

// The life of an upload, the life of a blob, and the two lies a store must not
// tell: that a file is there when it is not, and that a chunk was written when
// it was not.
//
// The keys and the envelope had tests; the store itself did not.  Every rule
// below is one an operator depends on when they push a binary to a fleet.

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// anOpenStore is a store in a temporary directory.
func anOpenStore(t *testing.T, key []byte) *Store {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open the store: %v", err)
	}
	if key != nil {
		s, err = OpenEncrypted(dir, key)
		if err != nil {
			t.Fatalf("open the sealed store: %v", err)
		}
	}
	return s
}

// anUploadedFile puts a file in the store in one call and returns its entry.
func anUploadedFile(t *testing.T, s *Store, name string, body []byte) Entry {
	t.Helper()
	entry, err := s.Put(name, body)
	if err != nil {
		t.Fatalf("put %s: %v", name, err)
	}
	return entry
}

// TestTheContentsAreTheAddress proves that two uploads of the same bytes are
// one blob, and that the digest in the entry is the digest of the bytes.
//
// The digest is what a console shows to prove what it is pushing, and what a
// beacon checks before it runs the file.  If the entry's digest were the
// digest of something else -- a name, a timestamp -- the check would pass for
// the wrong file.
func TestTheContentsAreTheAddress(t *testing.T) {
	s := anOpenStore(t, nil)
	body := []byte("the same bytes twice")
	first := anUploadedFile(t, s, "one.bin", body)
	second := anUploadedFile(t, s, "two.bin", body)
	if first.SHA256 != second.SHA256 {
		t.Fatalf("the same bytes have two digests: %s and %s", first.SHA256, second.SHA256)
	}
	if first.Size != int64(len(body)) {
		t.Fatalf("the size is %d, want %d", first.Size, len(body))
	}
	// One blob on disk, and both names read it.
	blobs, err := os.ReadDir(filepath.Join(s.Dir(), "blobs"))
	if err != nil {
		t.Fatalf("read the blobs: %v", err)
	}
	if len(blobs) != 1 {
		t.Fatalf("the store holds %d blobs for one file, want one", len(blobs))
	}
	for _, name := range []string{"one.bin", "two.bin"} {
		got, entry, err := s.Read(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("%s reads %q", name, got)
		}
		if entry.SHA256 != first.SHA256 {
			t.Fatalf("%s carries the digest %s", name, entry.SHA256)
		}
	}
}

// TestTheEntryOutlivesTheProcess proves that the index is what makes a store a
// store.
//
// A server restarts and the files are still there; a store that kept its index
// only in memory would come back empty with the blobs on disk and no way to
// name them, which is the same as a wipe with extra steps.
func TestTheEntryOutlivesTheProcess(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	anUploadedFile(t, s, "payload.bin", []byte("the payload"))
	again, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	entry, ok := again.Get("payload.bin")
	if !ok {
		t.Fatal("the artifact is missing after a reopen")
	}
	if entry.Size != int64(len("the payload")) {
		t.Fatalf("the entry is %+v", entry)
	}
	got, _, err := again.Read("payload.bin")
	if err != nil || string(got) != "the payload" {
		t.Fatalf("the reopened store reads %q (%v)", got, err)
	}
	// And the list is sorted by name, so two consoles show the same order.
	anUploadedFile(t, again, "another.bin", []byte("x"))
	names := []string{}
	for _, e := range again.List() {
		names = append(names, e.Name)
	}
	if len(names) != 2 || names[0] != "another.bin" || names[1] != "payload.bin" {
		t.Fatalf("the list is %v", names)
	}
}

// TestAChunkedUploadArrivesInOrderAndBecomesOneFile proves the upload path the
// console uses for anything bigger than a frame.
//
// The chunks are bounded, the offsets are checked, and the file only exists
// when the operator says the last chunk was the last.  The failure the offset
// check exists for: a lost chunk would otherwise be written into the middle of
// the file and the digest would no longer match what was uploaded.
func TestAChunkedUploadArrivesInOrderAndBecomesOneFile(t *testing.T) {
	s := anOpenStore(t, nil)
	body := bytes.Repeat([]byte("0123456789"), 100)
	if err := s.Begin("big.bin"); err != nil {
		t.Fatalf("begin: %v", err)
	}
	// The file does not exist yet: a half-uploaded artifact is not an
	// artifact, and a beacon that asked for it would get half a binary.
	if _, ok := s.Get("big.bin"); ok {
		t.Fatal("a half-uploaded artifact is already in the index")
	}
	const chunk = 64
	for off := 0; off < len(body); off += chunk {
		end := off + chunk
		if end > len(body) {
			end = len(body)
		}
		if _, err := s.Append("big.bin", int64(off), body[off:end]); err != nil {
			t.Fatalf("append at %d: %v", off, err)
		}
		if got := s.Pending("big.bin"); got != end {
			t.Fatalf("after the chunk at %d the store holds %d bytes", off, got)
		}
	}
	entry, err := s.Finish("big.bin")
	if err != nil {
		t.Fatalf("finish: %v", err)
	}
	if entry.Size != int64(len(body)) {
		t.Fatalf("the finished entry is %d bytes, want %d", entry.Size, len(body))
	}
	got, _, err := s.Read("big.bin")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("the chunked upload reads %d bytes, want %d", len(got), len(body))
	}
	// The upload is no longer pending, and finishing it again is a
	// refusal rather than an empty file.
	if got := s.Pending("big.bin"); got != 0 {
		t.Fatalf("the finished upload is still pending: %d bytes", got)
	}
	if _, err := s.Finish("big.bin"); !errors.Is(err, ErrNoSuchArtifact) {
		t.Fatalf("finishing twice answered %v", err)
	}
}

// TestAChunkOutOfOrderIsRefused proves the offset rule, which is the whole
// reason a chunked upload carries an offset.
//
// A chunk that skips ahead, a chunk that repeats an offset and a chunk that
// arrives before Begin are three the same mistake seen from three sides: the
// bytes would land somewhere the operator did not put them.
func TestAChunkOutOfOrderIsRefused(t *testing.T) {
	s := anOpenStore(t, nil)
	// Before Begin, for a name the store does not have: refused.
	if _, err := s.Append("nothing.bin", 0, []byte("x")); !errors.Is(err, ErrOffset) {
		t.Fatalf("a chunk for an upload that never began answered %v", err)
	}
	if err := s.Begin("file.bin"); err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := s.Append("file.bin", 0, []byte("abc")); err != nil {
		t.Fatalf("append: %v", err)
	}
	// The same offset twice, and a gap.
	if _, err := s.Append("file.bin", 0, []byte("abc")); !errors.Is(err, ErrOffset) {
		t.Fatalf("a repeated offset answered %v", err)
	}
	if _, err := s.Append("file.bin", 10, []byte("abc")); !errors.Is(err, ErrOffset) {
		t.Fatalf("a chunk that skips ahead answered %v", err)
	}
	// The store is unharmed by the refusals: the third byte is next.
	if n, err := s.Append("file.bin", 3, []byte("def")); err != nil || n != 6 {
		t.Fatalf("the store did not continue after a refused chunk: %d, %v", n, err)
	}
	if _, err := s.Finish("file.bin"); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if got, _, _ := s.Read("file.bin"); string(got) != "abcdef" {
		t.Fatalf("the file is %q, want the two good chunks", got)
	}
}

// TestAChunkThatIsTooLargeIsRefused proves the bound on one append.
//
// The bound is what makes a chunk fit in an operator frame.  A store that
// accepted a larger one would let a console build an upload the wire cannot
// carry and fail at the last step.
func TestAChunkThatIsTooLargeIsRefused(t *testing.T) {
	s := anOpenStore(t, nil)
	if err := s.Begin("huge.bin"); err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := s.Append("huge.bin", 0, make([]byte, MaxChunkSize+1)); !errors.Is(err, ErrBadChunk) {
		t.Fatalf("a chunk over the limit answered %v", err)
	}
	// Exactly the limit is fine: the bound is inclusive, or a file whose
	// size is a multiple of it could never be sent.
	if _, err := s.Append("huge.bin", 0, make([]byte, MaxChunkSize)); err != nil {
		t.Fatalf("a chunk of exactly the limit was refused: %v", err)
	}
}

// TestBeginStartsOver proves that Begin is a restart and not a resume.
//
// The console says "I am sending you a file", and the store takes it from the
// first byte whatever it had before.  An upload that resumed silently would
// make a console that reconnected write its first chunk at an offset it did
// not expect, and the digest would never match.
func TestBeginStartsOver(t *testing.T) {
	s := anOpenStore(t, nil)
	if err := s.Begin("again.bin"); err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := s.Append("again.bin", 0, []byte("first attempt")); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := s.Begin("again.bin"); err != nil {
		t.Fatalf("begin again: %v", err)
	}
	if got := s.Pending("again.bin"); got != 0 {
		t.Fatalf("a second begin kept %d bytes of the first upload", got)
	}
	if _, err := s.Append("again.bin", 0, []byte("second")); err != nil {
		t.Fatalf("append the second attempt: %v", err)
	}
	if _, err := s.Finish("again.bin"); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if got, _, _ := s.Read("again.bin"); string(got) != "second" {
		t.Fatalf("the file is %q, want the second attempt only", got)
	}
}

// TestAbortDropsTheUpload proves that a cancelled upload leaves nothing
// behind -- not a pending buffer, and not an artifact.
func TestAbortDropsTheUpload(t *testing.T) {
	s := anOpenStore(t, nil)
	if err := s.Begin("dropped.bin"); err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := s.Append("dropped.bin", 0, []byte("some bytes")); err != nil {
		t.Fatalf("append: %v", err)
	}
	s.Abort("dropped.bin")
	if got := s.Pending("dropped.bin"); got != 0 {
		t.Fatalf("the aborted upload still holds %d bytes", got)
	}
	if _, ok := s.Get("dropped.bin"); ok {
		t.Fatal("an aborted upload became an artifact")
	}
	if _, err := s.Finish("dropped.bin"); !errors.Is(err, ErrNoSuchArtifact) {
		t.Fatalf("finishing an aborted upload answered %v", err)
	}
	// Aborting what is not there is not an error: the operator's cancel
	// may arrive twice.
	s.Abort("never-existed.bin")
}

// TestAnAppendToAFinishedNameStartsAFreshUpload proves the replacement path.
//
// The console that pushes a new version of a file it already pushed sends the
// chunks without a Begin sometimes -- the frame order is the operator's.  The
// store takes the first chunk at offset zero as the start of a new upload,
// and the file that was there stays readable until the new one is finished.
func TestAnAppendToAFinishedNameStartsAFreshUpload(t *testing.T) {
	s := anOpenStore(t, nil)
	anUploadedFile(t, s, "replaced.bin", []byte("version one"))
	if _, err := s.Append("replaced.bin", 0, []byte("version two")); err != nil {
		t.Fatalf("the first chunk of a replacement was refused: %v", err)
	}
	// Until the new upload is finished, the old file is what is there.
	if got, _, err := s.Read("replaced.bin"); err != nil || string(got) != "version one" {
		t.Fatalf("a half-uploaded replacement changed the file to %q (%v)", got, err)
	}
	if _, err := s.Finish("replaced.bin"); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if got, _, _ := s.Read("replaced.bin"); string(got) != "version two" {
		t.Fatalf("the replacement is %q", got)
	}
}

// TestPutKeepsTheCreationTimeOfTheName proves the one line of Put that
// carries the history of a name.
//
// Put is a one-shot upload that replaces the file of the same name.  The
// version is new, so Updated moves; the name is old, so Created stays.  The
// console sorts by the name and shows the age of the entry from Created, and
// a store that reset it on every push would say that every file is as new as
// its last version.
func TestPutKeepsTheCreationTimeOfTheName(t *testing.T) {
	s := anOpenStore(t, nil)
	first := anUploadedFile(t, s, "history.bin", []byte("the first version"))
	time.Sleep(2 * time.Millisecond)
	second := anUploadedFile(t, s, "history.bin", []byte("the second version"))
	if !second.Created.Equal(first.Created) {
		t.Fatalf("the second version changed the creation time: %v, then %v",
			first.Created, second.Created)
	}
	if !second.Updated.After(first.Updated) {
		t.Fatalf("the second version did not move the update time: %v", second.Updated)
	}
	if second.Size != int64(len("the second version")) {
		t.Fatalf("the second version is %d bytes", second.Size)
	}
}

// TestRemoveDeletesTheBlobOnlyWhenNoOneElseUsesIt proves the second half of
// content addressing.
//
// Two names, one blob.  Removing one name must keep the bytes, or the other
// name is a pointer to nothing; removing the second must take the bytes too,
// or the store grows with files nobody can name.
func TestRemoveDeletesTheBlobOnlyWhenNoOneElseUsesIt(t *testing.T) {
	s := anOpenStore(t, nil)
	body := []byte("shared contents")
	anUploadedFile(t, s, "first.bin", body)
	entry := anUploadedFile(t, s, "second.bin", body)
	blob := filepath.Join(s.Dir(), "blobs", entry.SHA256+".bin")
	if _, err := os.Stat(blob); err != nil {
		t.Fatalf("the blob is not on disk: %v", err)
	}
	if err := s.Remove("first.bin"); err != nil {
		t.Fatalf("remove first: %v", err)
	}
	if _, err := os.Stat(blob); err != nil {
		t.Fatalf("removing one name deleted the blob of the other: %v", err)
	}
	if got, _, err := s.Read("second.bin"); err != nil || !bytes.Equal(got, body) {
		t.Fatalf("the second name lost its contents: %q (%v)", got, err)
	}
	if err := s.Remove("second.bin"); err != nil {
		t.Fatalf("remove second: %v", err)
	}
	if _, err := os.Stat(blob); !os.IsNotExist(err) {
		t.Fatalf("the blob stayed after its last name was removed: %v", err)
	}
	if err := s.Remove("second.bin"); !errors.Is(err, ErrNoSuchArtifact) {
		t.Fatalf("removing a name twice answered %v", err)
	}
}

// TestRemovingAnArtifactAlsoDropsItsUpload proves that a remove is a remove.
//
// An operator who removes a file and then finishes an upload of the same name
// in flight would otherwise leave a pending buffer that turns into a new
// artifact at the next chunk, which is the opposite of what they asked.
func TestRemovingAnArtifactAlsoDropsItsUpload(t *testing.T) {
	s := anOpenStore(t, nil)
	anUploadedFile(t, s, "inflight.bin", []byte("the old one"))
	if _, err := s.Append("inflight.bin", 0, []byte("the new one")); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := s.Remove("inflight.bin"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if got := s.Pending("inflight.bin"); got != 0 {
		t.Fatalf("the pending upload survived the remove: %d bytes", got)
	}
	if _, err := s.Finish("inflight.bin"); !errors.Is(err, ErrNoSuchArtifact) {
		t.Fatalf("finishing after a remove answered %v", err)
	}
}

// TestReadRangeServesTheChunkTheConsoleAsksFor proves the download side of the
// chunked upload.
//
// The console asks for a slice by offset and limit, and the store clamps a
// range that runs past the end instead of failing: the last chunk of a
// download is the one that hits the end, and a refusal there would make every
// download end in an error.
func TestReadRangeServesTheChunkTheConsoleAsksFor(t *testing.T) {
	s := anOpenStore(t, nil)
	body := []byte("0123456789")
	anUploadedFile(t, s, "digits.bin", body)
	cases := []struct {
		offset, limit int64
		want          string
	}{
		{0, 3, "012"},
		{3, 3, "345"},
		{8, 100, "89"},       // past the end, clamped
		{100, 3, ""},         // entirely past the end
		{0, 0, "0123456789"}, // no limit is the whole file
		{-5, 2, "01"},        // a negative offset is zero
	}
	for _, c := range cases {
		got, entry, err := s.ReadRange("digits.bin", c.offset, c.limit)
		if err != nil {
			t.Fatalf("range %d/%d: %v", c.offset, c.limit, err)
		}
		if string(got) != c.want {
			t.Fatalf("range %d/%d is %q, want %q", c.offset, c.limit, got, c.want)
		}
		if entry.Name != "digits.bin" {
			t.Fatalf("the range carries the entry %q", entry.Name)
		}
	}
	if _, _, err := s.ReadRange("nothing.bin", 0, 10); !errors.Is(err, ErrNoSuchArtifact) {
		t.Fatalf("a range of an unknown artifact answered %v", err)
	}
}

// TestTheStoreForgetsHalfWrittenUploadsWhenItRestarts proves that a restart is
// a restart.
//
// The pending uploads are in memory, so a server that comes back has them at
// zero.  That is the honest answer: the console that was uploading will ask
// for the state and start again, and a store that kept a truncated file and
// called it an artifact would push it to a fleet.
func TestTheStoreForgetsHalfWrittenUploadsWhenItRestarts(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := s.Begin("interrupted.bin"); err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := s.Append("interrupted.bin", 0, []byte("half")); err != nil {
		t.Fatalf("append: %v", err)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if got := again.Pending("interrupted.bin"); got != 0 {
		t.Fatalf("the reopened store remembers %d bytes of an upload", got)
	}
	if _, ok := again.Get("interrupted.bin"); ok {
		t.Fatal("a half-written upload came back as an artifact")
	}
}

// TestANameThatWouldLeaveTheStoreIsRefusedOnEveryPath proves that the name
// check is on the chunked path too.
//
// It was pinned for Put.  The chunked path is the one a console uses for a
// large file, and a name with a slash in it is a name that writes outside the
// directory of the store.
func TestANameThatWouldLeaveTheStoreIsRefusedOnEveryPath(t *testing.T) {
	s := anOpenStore(t, nil)
	for _, name := range []string{"", "   ", "../escape", "dir/file", `back\slash`, "a\x00b", ".", "..", strings.Repeat("a", MaxNameLength+1)} {
		if err := s.Begin(name); !errors.Is(err, ErrBadName) {
			t.Fatalf("Begin(%q) answered %v", name, err)
		}
		if _, err := s.Append(name, 0, []byte("x")); !errors.Is(err, ErrBadName) {
			t.Fatalf("Append(%q) answered %v", name, err)
		}
	}
	if _, err := s.Put("../escape", []byte("x")); !errors.Is(err, ErrBadName) {
		t.Fatalf("Put of a name that leaves answered %v", err)
	}
	// The store is still usable, and nothing was written above it.
	if _, err := os.Stat(filepath.Join(filepath.Dir(s.Dir()), "escape")); err == nil {
		t.Fatal("a refused name wrote a file outside the store")
	}
	anUploadedFile(t, s, "good.bin", []byte("fine"))
}

// TestWipeEmptiesTheStore proves the one call that throws the working area
// away.
//
// The store is a working area and not a backup: an engagement that ends wipes
// it.  A wipe that left the blobs would be disk that grows for ever; a wipe
// that left the index would be a store that claims files it no longer has.
func TestWipeEmptiesTheStore(t *testing.T) {
	s := anOpenStore(t, nil)
	anUploadedFile(t, s, "one.bin", []byte("one"))
	anUploadedFile(t, s, "two.bin", []byte("two"))
	if err := s.Begin("pending.bin"); err != nil {
		t.Fatalf("begin: %v", err)
	}
	if _, err := s.Append("pending.bin", 0, []byte("half")); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := s.Wipe(); err != nil {
		t.Fatalf("wipe: %v", err)
	}
	if entries := s.List(); len(entries) != 0 {
		t.Fatalf("the wiped store lists %v", entries)
	}
	if got := s.Pending("pending.bin"); got != 0 {
		t.Fatalf("the wipe kept %d bytes of a pending upload", got)
	}
	blobs, err := os.ReadDir(filepath.Join(s.Dir(), "blobs"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("read the blobs: %v", err)
	}
	if len(blobs) != 0 {
		t.Fatalf("the wipe left %d blobs on disk", len(blobs))
	}
	// The wiped store is still a store: the index on disk is empty too.
	again, err := Open(s.Dir())
	if err != nil {
		t.Fatalf("reopen after a wipe: %v", err)
	}
	if entries := again.List(); len(entries) != 0 {
		t.Fatalf("the reopened wiped store lists %v", entries)
	}
	if _, err := again.Put("after.bin", []byte("after")); err != nil {
		t.Fatalf("the wiped store refuses new files: %v", err)
	}
}

// TestASealedStoreReadsAndWritesTheSameWay proves that the key changes the
// bytes on disk and nothing else.
//
// A store is opened sealed or in the clear by the launch flag of the server,
// and every call after that is the same call.  A sealed store whose read path
// was only tested on a blob it did not write, or whose chunked path was not
// tested at all, is a fleet that cannot download what the console uploaded.
func TestASealedStoreReadsAndWritesTheSameWay(t *testing.T) {
	key := []byte("the key of the store, at least 32 bytes long")
	s := anOpenStore(t, key)
	if !s.Encrypted() {
		t.Fatal("a store opened with a key says it is in the clear")
	}
	body := bytes.Repeat([]byte("sealed"), 500)
	entry := anUploadedFile(t, s, "sealed.bin", body)
	// The blob on disk does not contain the plaintext.
	raw, err := os.ReadFile(filepath.Join(s.Dir(), "blobs", entry.SHA256+".bin"))
	if err != nil {
		t.Fatalf("read the blob: %v", err)
	}
	if bytes.Contains(raw, []byte("sealedsealed")) {
		t.Fatal("the sealed blob carries the plaintext")
	}
	if !bytes.HasPrefix(raw, []byte(envelope)) {
		t.Fatalf("the blob does not carry the envelope: %x", raw[:8])
	}
	// And the same bytes come back, whole and by range.
	got, _, err := s.Read("sealed.bin")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("the sealed store read %d bytes, want %d", len(got), len(body))
	}
	part, _, err := s.ReadRange("sealed.bin", 6, 6)
	if err != nil || string(part) != "sealed" {
		t.Fatalf("the sealed range is %q (%v)", part, err)
	}
	// A chunked upload through the sealed store is sealed as well.
	if err := s.Begin("chunked.bin"); err != nil {
		t.Fatalf("begin: %v", err)
	}
	data := []byte("a chunked file in a sealed store")
	for off := 0; off < len(data); off += 7 {
		end := off + 7
		if end > len(data) {
			end = len(data)
		}
		if _, err := s.Append("chunked.bin", int64(off), data[off:end]); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if _, err := s.Finish("chunked.bin"); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if got, _, err := s.Read("chunked.bin"); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("the chunked sealed file reads %q (%v)", got, err)
	}
}

// TestAClearStoreCannotOpenASealedIndex proves the one confusion the two
// modes can produce, and that it is refused at the door.
//
// A store opened without a key over a directory written with one would read
// the sealed index as JSON, fail to parse it, and -- the comment on load says
// it out loud -- a missing or broken index is not fatal for a store in the
// clear.  The store would then come up empty over a directory full of blobs
// it cannot name, and the operator would see a working store with nothing in
// it.  The index carries its envelope, so the clear store refuses to open
// instead of pretending.
func TestAClearStoreCannotOpenASealedIndex(t *testing.T) {
	dir := t.TempDir()
	sealed, err := OpenEncrypted(dir, []byte("the key of the store, at least 32 bytes long"))
	if err != nil {
		t.Fatalf("open sealed: %v", err)
	}
	anUploadedFile(t, sealed, "sealed.bin", []byte("the contents"))
	if _, err := Open(dir); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("a clear store opened a sealed index as %v", err)
	}
	// The refusal names the key: an operator who pointed the server at
	// the wrong directory has to be able to tell that from a corrupt one.
	if _, err := OpenEncrypted(dir, []byte("the wrong key, at least 32 bytes long")); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("the wrong key opened the sealed store as %v", err)
	}
}

// TestPutRefusesTooLargeAndTooMany proves the two bounds a store needs to be a
// working area and not a disk.
func TestPutRefusesTooLargeAndTooMany(t *testing.T) {
	s := anOpenStore(t, nil)
	if _, err := s.Put("giant.bin", make([]byte, MaxArtifactSize+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a file over the limit answered %v", err)
	}
	// The index has a bound too, and replacing an entry does not count
	// against it: a full store still accepts a new version of a name it
	// already has, or the last file could never be updated.
	for i := 0; i < MaxIndexEntries; i++ {
		if _, err := s.Put("f"+itoa(i), []byte{byte(i)}); err != nil {
			t.Fatalf("put %d of %d: %v", i, MaxIndexEntries, err)
		}
	}
	if _, err := s.Put("one-too-many.bin", []byte("x")); !errors.Is(err, ErrStoreFull) {
		t.Fatalf("an entry over the index limit answered %v", err)
	}
	if _, err := s.Put("f0", []byte("a new version")); err != nil {
		t.Fatalf("a full store refused a replacement: %v", err)
	}
	if err := s.Remove("f0"); err != nil {
		t.Fatalf("remove from a full store: %v", err)
	}
	if _, err := s.Put("now-there-is-room.bin", []byte("x")); err != nil {
		t.Fatalf("a store with a free slot refused a file: %v", err)
	}
}

// itoa is a small integer to string, so the test does not import strconv for
// one call.
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var digits []byte
	for i > 0 {
		digits = append([]byte{byte('0' + i%10)}, digits...)
		i /= 10
	}
	return string(digits)
}
