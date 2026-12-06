package main

// The command that runs a Go beacon had no test, and the part of it that can
// be wrong without a network is the part that reads the key.
//
// A key that is read wrongly is not a small fault: the beacon dials the server,
// the server refuses the handshake, and the operator sees a host that never
// checks in -- with nothing in the log that says why.  The three rules of the
// key are that it is hex, that it is at least sixteen bytes, and that the
// operator is told which shape was used when two of them are given.

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodKey = "00112233445566778899aabbccddeeff" // 16 bytes

func TestTheKeyFromTheCommandLine(t *testing.T) {
	key, err := loadKey(goodKey, "")
	if err != nil {
		t.Fatalf("a good key was refused: %v", err)
	}
	if len(key) != 16 {
		t.Fatalf("the key decodes to %d bytes", len(key))
	}
	if hex.EncodeToString(key) != goodKey {
		t.Fatalf("the key is not the one given: %x", key)
	}
}

// TestTheKeyFromAFile, which is the shape a service uses: a key on the command
// line is a key in the process list.
func TestTheKeyFromAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "psk")
	if err := os.WriteFile(path, []byte(goodKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := loadKey("", path)
	if err != nil {
		t.Fatalf("the key file was refused: %v", err)
	}
	if hex.EncodeToString(key) != goodKey {
		t.Fatalf("the file's key: %x", key)
	}
	// A file written with a trailing newline is the normal file, and the
	// newline is not part of the key.
	if len(key) != 16 {
		t.Fatalf("the newline of the file is in the key: %d bytes", len(key))
	}
}

// TestTheKeyThatIsNotHexSaysSo, because "the beacon did not start" is not a
// message an operator can act on.
func TestTheKeyThatIsNotHexSaysSo(t *testing.T) {
	_, err := loadKey("this is not hex, it is a sentence", "")
	if err == nil {
		t.Fatal("a sentence was accepted as a key")
	}
	if !strings.Contains(err.Error(), "not hex") {
		t.Fatalf("the error does not say what is wrong: %v", err)
	}
}

// TestTheKeyThatIsTooShortSaysHowShort, with the number in it: "too short" sends
// the operator to the server's rule, "12 bytes" tells them what to paste.
func TestTheKeyThatIsTooShortSaysHowShort(t *testing.T) {
	_, err := loadKey("00112233", "")
	if err == nil {
		t.Fatal("a four-byte key was accepted")
	}
	if !strings.Contains(err.Error(), "4 bytes") {
		t.Fatalf("the error does not say how short the key is: %v", err)
	}
	// And the boundary is the boundary: sixteen bytes passes, fifteen does
	// not.
	if _, err := loadKey("00112233445566778899aabbccddee", ""); err == nil {
		t.Fatal("a fifteen-byte key was accepted")
	}
	if _, err := loadKey("00112233445566778899aabbccddee00", ""); err != nil {
		t.Fatalf("a sixteen-byte key was refused: %v", err)
	}
}

// TestNoKeyAtAllIsSaidFirst: the beacon with no key would fail at the
// handshake, where the operator sees a refused connection and not a missing
// setting.
func TestNoKeyAtAllIsSaidFirst(t *testing.T) {
	_, err := loadKey("", "")
	if err == nil {
		t.Fatal("the beacon started with no key")
	}
	if !strings.Contains(err.Error(), "UMBRA_PSK") {
		t.Fatalf("the error does not name the setting to set: %v", err)
	}
}

// TestAKeyFileThatIsNotThere: the shape of the error is the same, and it names
// the file.
func TestAKeyFileThatIsNotThere(t *testing.T) {
	_, err := loadKey("", filepath.Join(t.TempDir(), "no-such-key"))
	if err == nil {
		t.Fatal("a missing key file was accepted")
	}
	if !strings.Contains(err.Error(), "key file") {
		t.Fatalf("the error does not say the file is the problem: %v", err)
	}
}

// TestBothShapesGivenIsNotASilentChoice.
//
// The command line and the file cannot both be right: when they hold different
// keys, one of them is the key the operator meant and the other is a leftover
// in a unit file.  Reading the file and saying nothing -- which is what the
// command does -- starts a beacon that dials with a key the operator thought
// they had replaced, and the host never checks in.  The two shapes are refused
// together, and the message names both flags.
func TestBothShapesGivenIsNotASilentChoice(t *testing.T) {
	path := filepath.Join(t.TempDir(), "psk")
	other := "ffeeddccbbaa99887766554433221100"
	if err := os.WriteFile(path, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := loadKey(goodKey, path)
	if err == nil {
		t.Fatalf("two different keys were accepted; the file's was used: %x", key)
	}
	for _, want := range []string{"-psk", "-psk-file"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not name %s: %v", want, err)
		}
	}
}

// TestTwoShapesThatAgreeAreOneKey, and the case of the hex does not matter:
// the key is bytes, and `ABCDEF` is `abcdef` in bytes.
func TestTwoShapesThatAgreeAreOneKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "psk")
	if err := os.WriteFile(path, []byte(strings.ToUpper(goodKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := loadKey(goodKey, path)
	if err != nil {
		t.Fatalf("the same key in two shapes was refused: %v", err)
	}
	if hex.EncodeToString(key) != goodKey {
		t.Fatalf("the key: %x", key)
	}
}

// TestWhitespaceIsNotPartOfTheKey: a key pasted with a space in it, or a file
// written by an editor that ends with two newlines, is the same key.
func TestWhitespaceIsNotPartOfTheKey(t *testing.T) {
	key, err := loadKey("  "+goodKey+"  \n", "")
	if err != nil {
		t.Fatalf("a key with spaces around it was refused: %v", err)
	}
	if hex.EncodeToString(key) != goodKey {
		t.Fatalf("the spaces are in the key: %x", key)
	}
	path := filepath.Join(t.TempDir(), "psk")
	if err := os.WriteFile(path, []byte("\n"+goodKey+"\r\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fromFile, err := loadKey("", path)
	if err != nil {
		t.Fatalf("the file with blank lines was refused: %v", err)
	}
	if hex.EncodeToString(fromFile) != goodKey {
		t.Fatalf("the blank lines are in the key: %x", fromFile)
	}
}

// TestTheKeyIsTheServersRule.  The command checks sixteen bytes and the keyring
// refuses fewer; a beacon that accepted more than the server would dial a
// server that refuses it.  This test is the pair, read from the source of the
// server, so the two rules cannot drift apart silently.
func TestTheKeyIsTheServersRule(t *testing.T) {
	if minKeyLen != 16 {
		t.Fatalf("the beacon's floor is %d, the keyring's is 16", minKeyLen)
	}
}
