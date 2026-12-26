// Package backup copies the data set a deployment cannot rebuild —
// the state snapshot, the audit ledger, the approval queue, the
// sealed second factors, the file store — into one directory with a
// manifest, and puts it back again.
//
// Backup is a copy. Restore is a command. Recovery is a proof: the
// manifest carries a SHA-256 of every file, and a restore that finds
// a mismatch stops instead of installing a backup whose bytes have
// changed since it was taken. See docs/BACKUP-RECOVERY.md for the
// file set and the key rule this package follows: the keys are never
// in the backup, because a backup that contains them is a backup of
// the whole fleet, and it belongs somewhere the data does not.
package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// ManifestName is the file the manifest is written as, inside the
// backup directory.
const ManifestName = "manifest.json"

// extraFiles are the data files beside the state snapshot and the
// audit ledger that the server keeps in the same directory and
// cannot rebuild.  A missing one is skipped, not an error: not every
// deployment runs every watch.
var extraFiles = []string{
	"approval.json",
	"otp.json",
	"baseline.json",
	"canary.json",
	"silences.json",
	"onboard.json",
}

// extraDirs are the directories in the data set.  They are copied
// whole: the file store is content-addressed uploads, and a case
// directory is an operator's working notes.
var extraDirs = []string{
	"artifacts",
	"casefile",
	"armory",
}

// File is one entry of the manifest: where the file sits in the
// backup, where it belongs, and what it hashes to.
type File struct {
	Backup string `json:"backup"`
	Target string `json:"target"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest is the record of one backup.
type Manifest struct {
	CreatedAt    string `json:"created_at"`
	Files        []File `json:"files"`
	// KeysIncluded is always false, stated rather than implied: the
	// agent PSK and the vault key are not copied, and a restore does
	// not bring them back.  They travel separately or not at all.
	KeysIncluded bool `json:"keys_included"`
}

// Write copies the data set rooted at the state file's directory
// into dir, which it creates, and returns the manifest it wrote.
func Write(dir, dataFile, auditFile string) (*Manifest, error) {
	dataDir := filepath.Dir(dataFile)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("backup: create %s: %w", dir, err)
	}
	m := &Manifest{CreatedAt: time.Now().UTC().Format(time.RFC3339)}
	seen := map[string]bool{}
	add := func(src string) error {
		rel, err := filepath.Rel(dataDir, src)
		if err != nil {
			rel = src
		}
		if seen[rel] {
			return nil
		}
		seen[rel] = true
		dst := filepath.Join(dir, rel)
		sum, size, err := copyFile(src, dst)
		if err != nil {
			return err
		}
		m.Files = append(m.Files, File{Backup: rel, Target: src, Size: size, SHA256: sum})
		return nil
	}
	for _, pat := range []string{filepath.Base(dataFile) + "*", filepath.Base(auditFile) + "*"} {
		matches, err := filepath.Glob(filepath.Join(dataDir, pat))
		if err != nil {
			return nil, fmt.Errorf("backup: %w", err)
		}
		sort.Strings(matches)
		for _, src := range matches {
			if info, err := os.Stat(src); err == nil && info.IsDir() {
				continue
			}
			if err := add(src); err != nil {
				return nil, err
			}
		}
	}
	for _, name := range extraFiles {
		src := filepath.Join(dataDir, name)
		if _, err := os.Stat(src); err != nil {
			continue
		}
		if err := add(src); err != nil {
			return nil, err
		}
	}
	for _, name := range extraDirs {
		root := filepath.Join(dataDir, name)
		if _, err := os.Stat(root); err != nil {
			continue
		}
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			return add(p)
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Backup < m.Files[j].Backup })
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("backup: manifest: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestName), append(raw, '\n'), 0o640); err != nil {
		return nil, fmt.Errorf("backup: write manifest: %w", err)
	}
	return m, nil
}

// Restore puts a backup back.  Every file is hash-checked before
// anything is installed; a file that already exists at its target is
// first moved aside as <name>.pre-restore, so a restore is never the
// only copy of what it replaced.
func Restore(dir string) (*Manifest, error) {
	raw, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return nil, fmt.Errorf("backup: read manifest: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("backup: manifest: %w", err)
	}
	for _, f := range m.Files {
		src := filepath.Join(dir, f.Backup)
		sum, _, err := hashFile(src)
		if err != nil {
			return nil, err
		}
		if sum != f.SHA256 {
			return nil, fmt.Errorf("backup: %s hashes to %s, the manifest says %s: refusing to restore",
				f.Backup, sum, f.SHA256)
		}
	}
	for _, f := range m.Files {
		dst := f.Target
		if _, err := os.Stat(dst); err == nil {
			aside := dst + ".pre-restore"
			if err := os.Rename(dst, aside); err != nil {
				return nil, fmt.Errorf("backup: set %s aside: %w", dst, err)
			}
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return nil, fmt.Errorf("backup: create %s: %w", filepath.Dir(dst), err)
		}
		if _, _, err := copyFile(filepath.Join(dir, f.Backup), dst); err != nil {
			return nil, err
		}
	}
	return &m, nil
}

// copyFile copies one file, returning its SHA-256 and size.  The
// destination gets the restrictive mode the data set uses.
func copyFile(src, dst string) (string, int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", 0, fmt.Errorf("backup: open %s: %w", src, err)
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return "", 0, fmt.Errorf("backup: create %s: %w", filepath.Dir(dst), err)
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return "", 0, fmt.Errorf("backup: create %s: %w", tmp, err)
	}
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(out, h), in)
	if err != nil {
		out.Close()
		return "", 0, fmt.Errorf("backup: copy %s: %w", src, err)
	}
	if err := out.Close(); err != nil {
		return "", 0, fmt.Errorf("backup: close %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		return "", 0, fmt.Errorf("backup: install %s: %w", dst, err)
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, fmt.Errorf("backup: open %s: %w", path, err)
	}
	defer f.Close()
	h := sha256.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return "", 0, fmt.Errorf("backup: read %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}

// Summary is the one-line account of a backup or a restore, for the
// command line.
func Summary(m *Manifest) string {
	keys := "not included"
	if m.KeysIncluded {
		keys = "included"
	}
	return fmt.Sprintf("%d files, keys %s, taken %s", len(m.Files), keys, m.CreatedAt)
}
