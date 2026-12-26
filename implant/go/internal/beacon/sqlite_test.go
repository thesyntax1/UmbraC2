package beacon

import (
	"os"
	"testing"
)

// The cookie store fixture: a real SQLite file with one v10 cookie,
// one legacy cookie in the clear, and one under another key.
func TestSqliteReaderWalksTheCookieStore(t *testing.T) {
	data, err := os.ReadFile("testdata/chromium_cookies.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	db, err := openSqlite(data)
	if err != nil {
		t.Fatal(err)
	}
	root, columns, err := db.table("cookies")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"host_key", "name", "encrypted_value", "value"} {
		if sqliteColumnIndex(columns, want) < 0 {
			t.Fatalf("the cookies table has no %s column (have %v)", want, columns)
		}
	}
	rows, err := db.rows(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows: got %d, want 3", len(rows))
	}
}

func TestChromiumCookiesAreHonestAboutTheSealedOnes(t *testing.T) {
	records, err := chromiumCookies("testdata/chromium_cookies.sqlite", "chrome")
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 {
		t.Fatalf("records: got %d, want 3", len(records))
	}
	byAccount := map[string]credentialRecord{}
	for _, record := range records {
		byAccount[record.Account] = record
	}
	session := byAccount["sessionid"]
	if session.Kind != "cookie" || session.Target != ".example.com" {
		t.Fatalf("session: %+v", session)
	}
	// This implant holds no master key: the sealed cookie is named
	// and stays sealed.
	if session.Confidence != 40 || session.Secret != "" {
		t.Fatalf("sealed cookie must be honest: %+v", session)
	}
	legacy := byAccount["oldpref"]
	if legacy.Confidence != 90 || legacy.Secret != "plaintext-legacy-value" {
		t.Fatalf("legacy cookie must read in the clear: %+v", legacy)
	}
}

func TestFirefoxCookiesAreInTheClear(t *testing.T) {
	records, err := firefoxCookies("testdata/firefox_cookies.sqlite")
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("records: got %d, want 2", len(records))
	}
	var session *credentialRecord
	for i := range records {
		if records[i].Account == "sessionid" {
			session = &records[i]
		}
	}
	if session == nil {
		t.Fatal("the session cookie is missing")
	}
	if session.Target != "example.com" || session.Confidence != 90 || session.Secret != "ff-session-value" {
		t.Fatalf("session: %+v", *session)
	}
}
