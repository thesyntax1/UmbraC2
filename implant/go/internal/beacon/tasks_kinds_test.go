package beacon

// The kinds the Go implant shares with the other implants: scan,
// proc.kill, download, touch, cwd and screenshot, plus the per-platform
// readers behind ps, av.survey, usb.history and wifi.profiles.
//
// Each owes the operator the same words the Rust implant uses, because
// the same operator reads them on every host: "scan requires args.host"
// is identical here and there, on purpose.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// The capability list and the dispatch table have to agree (a test in
// beacon_test.go walks both); this one pins that the kinds are listed at
// all, so dropping one is a deliberate act.
func TestTheSharedKindsAreAdvertised(t *testing.T) {
	advertised := map[string]bool{}
	for _, kind := range Capabilities() {
		if name, ok := kind.(string); ok {
			advertised[name] = true
		}
	}
	for _, kind := range []string{"cwd", "download", "proc.kill", "scan", "screenshot", "touch"} {
		if !advertised[kind] {
			t.Fatalf("%s is not in the capability list", kind)
		}
	}
}

// The scan walks a target the operator wrote: CIDR blocks from their
// network address, capped; one address as itself.
func TestTheScanExpandsItsTargets(t *testing.T) {
	hosts, err := expandScanTarget("10.0.0.0/30", 256)
	if err != nil {
		t.Fatalf("expand: %v", err)
	}
	if len(hosts) != 4 || hosts[0].String() != "10.0.0.0" || hosts[3].String() != "10.0.0.3" {
		t.Fatalf("a /30 is 4 hosts from the network address, got %v", hosts)
	}
	hosts, err = expandScanTarget("10.0.0.0/24", 5)
	if err != nil || len(hosts) != 5 {
		t.Fatalf("the cap stops the walk: %v (%v)", hosts, err)
	}
	hosts, err = expandScanTarget("2001:db8::/126", 256)
	if err != nil || len(hosts) != 4 || hosts[0].String() != "2001:db8::" {
		t.Fatalf("a v6 /126: %v (%v)", hosts, err)
	}
	hosts, err = expandScanTarget("192.0.2.7", 256)
	if err != nil || len(hosts) != 1 || hosts[0].String() != "192.0.2.7" {
		t.Fatalf("one address is itself: %v (%v)", hosts, err)
	}
	if _, err := expandScanTarget("10.0.0.0/33", 256); err == nil || !strings.Contains(err.Error(), "prefix length is out of range") {
		t.Fatalf("a /33 is refused by name: %v", err)
	}
	if _, err := expandScanTarget("nonsense", 256); err == nil || !strings.Contains(err.Error(), "scan nonsense") {
		t.Fatalf("a bad address is refused by name: %v", err)
	}
}

// Ports: lists, ranges, and the refusals.
func TestTheScanPortList(t *testing.T) {
	ports, err := parseScanPorts("22,80,443", 256)
	if err != nil || fmt.Sprint(ports) != "[22 80 443]" {
		t.Fatalf("the default list: %v (%v)", ports, err)
	}
	ports, err = parseScanPorts("8000-8002", 256)
	if err != nil || fmt.Sprint(ports) != "[8000 8001 8002]" {
		t.Fatalf("a range: %v (%v)", ports, err)
	}
	ports, err = parseScanPorts("1-100", 3)
	if err != nil || len(ports) != 3 {
		t.Fatalf("the cap stops the range: %v (%v)", ports, err)
	}
	for _, bad := range []string{"", "abc", "70000", "90-80"} {
		if _, err := parseScanPorts(bad, 256); err == nil {
			t.Fatalf("%q must be refused", bad)
		}
	}
}

// The scan itself, against a listener this test opens: the open port is
// reported, the closed one is not, and the summary counts honestly.
func TestTheScanFindsTheOpenPort(t *testing.T) {
	b := &Beacon{}
	out := b.taskScan(map[string]any{})
	if out.Code != 1 || out.Err != "scan requires args.host" {
		t.Fatalf("no host is refused by name: %d %q", out.Code, out.Err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("the test listener: %v", err)
	}
	defer listener.Close()
	openPort := listener.Addr().(*net.TCPAddr).Port
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("the second listener: %v", err)
	}
	closedPort := other.Addr().(*net.TCPAddr).Port
	other.Close()
	spec := strconv.Itoa(openPort) + "," + strconv.Itoa(closedPort)
	out = b.taskScan(map[string]any{"host": "127.0.0.1", "ports": spec, "timeout_ms": uint64(900)})
	if out.Code != 0 {
		t.Fatalf("the scan answered %d: %s", out.Code, out.Err)
	}
	text := string(out.Out)
	if !strings.Contains(text, fmt.Sprintf("127.0.0.1:%d open", openPort)) {
		t.Fatalf("the open port is reported: %q", text)
	}
	if strings.Contains(text, fmt.Sprintf("127.0.0.1:%d open", closedPort)) {
		t.Fatalf("the closed port is not reported: %q", text)
	}
	if !strings.Contains(text, "1 open of 2 probes (1 hosts x 2 ports)") {
		t.Fatalf("the summary counts: %q", text)
	}
	if out.Extra["open"] != uint64(1) || out.Extra["probes"] != uint64(2) {
		t.Fatalf("the meta counts: %v", out.Extra)
	}
}

// A download is one chunk with its place in the file and its hash.
func TestTheDownloadReadsAChunkAndHashesIt(t *testing.T) {
	b := &Beacon{}
	dir := t.TempDir()
	path := filepath.Join(dir, "data.bin")
	if err := os.WriteFile(path, []byte("0123456789"), 0666); err != nil {
		t.Fatal(err)
	}
	out := b.taskDownload(map[string]any{"path": path, "offset": uint64(4), "limit": uint64(3)})
	if out.Code != 0 || string(out.Out) != "456" {
		t.Fatalf("the chunk: %d %q (%s)", out.Code, out.Out, out.Err)
	}
	digest := sha256.Sum256([]byte("456"))
	if out.Extra["total"] != uint64(10) || out.Extra["offset"] != uint64(4) || out.Extra["eof"] != false {
		t.Fatalf("the meta of a middle chunk: %v", out.Extra)
	}
	if out.Extra["sha256"] != hex.EncodeToString(digest[:]) {
		t.Fatalf("the hash of the chunk: %v", out.Extra["sha256"])
	}
	out = b.taskDownload(map[string]any{"path": path, "offset": uint64(9)})
	if out.Code != 0 || string(out.Out) != "9" || out.Extra["eof"] != true {
		t.Fatalf("the last chunk knows it is last: %d %q %v", out.Code, out.Out, out.Extra)
	}
	out = b.taskDownload(map[string]any{"path": path, "offset": uint64(11)})
	if out.Code != 1 || !strings.Contains(out.Err, "past end") {
		t.Fatalf("past the end is refused: %d %q", out.Code, out.Err)
	}
	out = b.taskDownload(map[string]any{})
	if out.Code != 1 || out.Err != "download requires args.path" {
		t.Fatalf("no path is refused by name: %d %q", out.Code, out.Err)
	}
	out = b.taskDownload(map[string]any{"path": dir})
	if out.Code != 1 || !strings.Contains(out.Err, "is a directory") {
		t.Fatalf("a directory is refused: %d %q", out.Code, out.Err)
	}
}

// Touch creates what is missing and stamps what is there.
func TestTheTouchCreatesAndStamps(t *testing.T) {
	b := &Beacon{}
	path := filepath.Join(t.TempDir(), "made.txt")
	out := b.taskTouch(map[string]any{"path": path})
	if out.Code != 0 || string(out.Out) != fmt.Sprintf("created %s (0 bytes)\n", path) {
		t.Fatalf("the creation: %d %q (%s)", out.Code, out.Out, out.Err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the file is there: %v", err)
	}
	if err := os.WriteFile(path, []byte("abc"), 0666); err != nil {
		t.Fatal(err)
	}
	out = b.taskTouch(map[string]any{"path": path})
	if out.Code != 0 || string(out.Out) != fmt.Sprintf("touched %s (3 bytes)\n", path) {
		t.Fatalf("the stamp keeps the content: %d %q (%s)", out.Code, out.Out, out.Err)
	}
	out = b.taskTouch(map[string]any{})
	if out.Code != 1 || out.Err != "touch requires args.path" {
		t.Fatalf("no path is refused by name: %d %q", out.Code, out.Err)
	}
}

// cwd is pwd under the other name the protocol gives it.
func TestTheCwdAnswersLikeThePwd(t *testing.T) {
	b := &Beacon{}
	viaCwd := b.runTask("cwd", map[string]any{})
	viaPwd := b.runTask("pwd", map[string]any{})
	if viaCwd.Code != 0 || string(viaCwd.Out) != string(viaPwd.Out) {
		t.Fatalf("cwd and pwd disagree: %q vs %q", viaCwd.Out, viaPwd.Out)
	}
}

// proc.kill by pid ends a real child; by name it finds by substring.
func TestTheProcKillEndsAChildByItsPid(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the child below is the POSIX sleep; the Windows build is covered by the compile")
	}
	b := &Beacon{}
	out := b.taskProcKill(map[string]any{})
	if out.Code != 1 || out.Err != "proc.kill needs a pid or a name" {
		t.Fatalf("no target is refused by name: %d %q", out.Code, out.Err)
	}
	child := exec.Command("sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatalf("the child: %v", err)
	}
	pid := child.Process.Pid
	out = b.taskProcKill(map[string]any{"pid": uint64(pid)})
	if out.Code != 0 || string(out.Out) != fmt.Sprintf("terminated: %d\n", pid) {
		t.Fatalf("the kill: %d %q (%s)", out.Code, out.Out, out.Err)
	}
	if err := child.Wait(); err == nil {
		t.Fatalf("the child is still running")
	}
}

// The name match is the substring of the other implants, over the name
// and the command line alike.
func TestTheProcKillFindsByName(t *testing.T) {
	list := []Process{
		{PID: 11, Name: "sshd", Args: "/usr/sbin/sshd -D"},
		{PID: 12, Name: "bash", Args: "/bin/bash"},
		{PID: 13, Name: "sleep", Args: "sleep 30"},
	}
	if got := findProcesses(list, "SSH"); len(got) != 1 || got[0].PID != 11 {
		t.Fatalf("by name, any case: %v", got)
	}
	if got := findProcesses(list, "sleep 30"); len(got) != 1 || got[0].PID != 13 {
		t.Fatalf("by command line: %v", got)
	}
	if got := findProcesses(list, "zzz"); len(got) != 0 {
		t.Fatalf("no match is empty: %v", got)
	}
}

// The screenshot answers with a PNG, or says plainly that this host has
// no way to take one.  Both are honest; a fake picture is not.
func TestTheScreenshotAnswersHonestly(t *testing.T) {
	b := &Beacon{}
	out := b.taskScreenshot(map[string]any{})
	if out.Code == 1 {
		if !strings.Contains(out.Err, "not readable") && !strings.Contains(out.Err, "could not be captured") {
			t.Fatalf("the refusal names the problem: %q", out.Err)
		}
		return
	}
	if out.Code != 0 {
		t.Fatalf("the screenshot answered %d: %s", out.Code, out.Err)
	}
	if out.Extra["format"] != "png" || len(out.Out) <= 128 || string(out.Out[:4]) != "\x89PNG" {
		t.Fatalf("a picture is a PNG: format=%v bytes=%d", out.Extra["format"], len(out.Out))
	}
}

// The platform process tables, parsed.
func TestTheDarwinProcessTableReads(t *testing.T) {
	text := "  101     1 /sbin/launchd\n  472   101 /usr/sbin/sshd\n  900   472 bash -l\n"
	procs := parseDarwinPS(text)
	if len(procs) != 3 || procs[1].PID != 472 || procs[1].PPID != 101 || procs[2].Name != "bash -l" {
		t.Fatalf("the ps rows: %+v", procs)
	}
}

func TestTheWindowsProcessTableReads(t *testing.T) {
	text := "4|0|System|\r\n472|101|sshd.exe|C:\\\\Windows\\\\sshd.exe -D\r\n900|472|pwsh.exe|pwsh -NoProfile\r\n"
	procs := parseWindowsProcesses(text)
	if len(procs) != 3 || procs[1].Name != "sshd.exe" || procs[1].PPID != 101 {
		t.Fatalf("the CIM rows: %+v", procs)
	}
	if procs[2].Args != "pwsh -NoProfile" {
		t.Fatalf("the command line is the remainder: %+v", procs[2])
	}
}

// The Windows senses: netsh listings and the tasklist filter.
func TestTheNetshListingsRead(t *testing.T) {
	networks := "Interface name : Wi-Fi\n    SSID 1 : HomeNet\n        BSSID 1                : aa:bb:cc:dd:ee:ff\n    SSID 2 : CoffeeShop\n"
	got := parseNetshNetworks(networks)
	if len(got) != 2 || !strings.Contains(got[0], "HomeNet") {
		t.Fatalf("the SSIDs: %v", got)
	}
	profiles := "Profiles on interface Wi-Fi:\n\nUser profiles\n-------------\n    All User Profile     : HomeNet\n    All User Profile     : Coffee Shop Guest\n"
	got = parseNetshProfiles(profiles)
	if len(got) != 2 || got[0] != "HomeNet" || got[1] != "Coffee Shop Guest" {
		t.Fatalf("the profiles: %q", got)
	}
}

func TestTheAVFilterAndTasklistRead(t *testing.T) {
	names := []string{"falcon-sensor.exe", "chrome.exe", "CrowdStrike", "csfalconservice.exe", "chrome.exe"}
	got := filterAVNames(names)
	want := []string{"CrowdStrike", "csfalconservice.exe", "falcon-sensor.exe"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("the filter: %v", got)
	}
	csv := "\"csfalconservice.exe\",\"1234\",\"Services\"\r\n\"chrome.exe\",\"999\",\"Console\"\r\n"
	fields := csvFirstFields(csv)
	if len(fields) != 2 || fields[0] != "csfalconservice.exe" {
		t.Fatalf("the tasklist fields: %q", fields)
	}
}
