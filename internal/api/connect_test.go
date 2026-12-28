package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	v1 "github.com/MohZeh/Darban-VPN/v2/api/v1"
	"github.com/MohZeh/Darban-VPN/v2/internal/strictjson"
)

// fakeCore listens where --connect passes a request, keeps each request it is given whole, and answers with answer.
func fakeCore(t *testing.T, answer []byte) (string, <-chan []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "api.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("no Unix socket here: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan []byte, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			data, _ := io.ReadAll(c)
			got <- data
			c.Write(answer)
			c.Close()
		}
	}()
	return path, got
}

func testConnector(socket string) connector {
	return connector{euid: 1000, socket: socket, request: 5 * time.Second, stall: 5 * time.Second, answer: 5 * time.Second}
}

func connectOnce(c connector, stdin io.Reader) (int, string, string) {
	var out, errText bytes.Buffer
	rc := connect(c, stdin, &out, &errText)
	return rc, out.String(), errText.String()
}

// A whole round: the request goes to the socket as it came, its writing side is closed, and the answer comes back as the
// core wrote it, whatever it holds.
func TestConnectPassesOneRoundAsItCame(t *testing.T) {
	answer := []byte(`{"status":"ok","result":{"x":1}}` + "\n")
	socket, got := fakeCore(t, answer)
	request := `{"program":{"key":"drbp_x"},"verb":"whoami","params":{}}`
	rc, out, errText := connectOnce(testConnector(socket), strings.NewReader(request))
	if rc != ConnectAnswered || out != string(answer) || errText != "" {
		t.Fatalf("connect: %d, %q, %q", rc, out, errText)
	}
	if sent := <-got; string(sent) != request {
		t.Errorf("the core was given %q", sent)
	}
	// What the core answers is passed, not judged: a failed response too, and the exit status stays 0.
	failed := []byte(`{"status":"failed","error":"program_refused","code":"DRB-AUTH-301"}` + "\n")
	socket, _ = fakeCore(t, failed)
	if rc, out, _ := connectOnce(testConnector(socket), strings.NewReader("{}")); rc != ConnectAnswered || out != string(failed) {
		t.Errorf("a failed response: %d, %q", rc, out)
	}
}

// The largest answer of the interface, a part of a backup, passes whole.
func TestConnectPassesTheLargestAnswer(t *testing.T) {
	answer := append([]byte(`{"status":"ok","result":{"data":"`), bytes.Repeat([]byte("A"), (v1.DownloadPartSize*4)/3+4)...)
	answer = append(answer, []byte(`"}}`+"\n")...)
	socket, _ := fakeCore(t, answer)
	rc, out, _ := connectOnce(testConnector(socket), strings.NewReader("{}"))
	if rc != ConnectAnswered || out != string(answer) {
		t.Errorf("the largest answer: %d, %d bytes of %d", rc, len(out), len(answer))
	}
}

// No socket: the program reads a response of the contract all the same, core_unavailable, and the exit status says it.
func TestConnectWithoutTheCore(t *testing.T) {
	rc, out, _ := connectOnce(testConnector(filepath.Join(t.TempDir(), "none.sock")), strings.NewReader("{}"))
	var resp v1.Response
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("not JSON: %q", out)
	}
	if rc != ConnectUnavailable || resp.Status != v1.StatusFailed || resp.Error != "core_unavailable" || resp.Code != "DRB-CORE-501" {
		t.Errorf("no socket: %d, %+v", rc, resp)
	}
	if err := resp.Validate(); err != nil {
		t.Errorf("the response is not one of the contract: %v", err)
	}
	// A core that closes without a word is the same.
	socket, _ := fakeCore(t, nil)
	if rc, out, _ := connectOnce(testConnector(socket), strings.NewReader("{}")); rc != ConnectUnavailable || !strings.Contains(out, "core_unavailable") {
		t.Errorf("no answer: %d, %q", rc, out)
	}
}

// Too large a request is passed one byte past the limit, so the core refuses it and says so in its own response.
func TestConnectPassesTooLargeARequestForTheCoreToRefuse(t *testing.T) {
	socket, got := fakeCore(t, []byte(`{"status":"failed"}`+"\n"))
	big := strings.Repeat("a", strictjson.MaxSize+5000)
	if rc, _, _ := connectOnce(testConnector(socket), strings.NewReader(big)); rc != ConnectAnswered {
		t.Errorf("too large: %d", rc)
	}
	if sent := <-got; len(sent) != strictjson.MaxSize+1 {
		t.Errorf("the core was given %d bytes", len(sent))
	}
}

// Root is refused before anything is read or sent: --connect is the account darban-api's.
func TestConnectRefusesRoot(t *testing.T) {
	socket, got := fakeCore(t, []byte("{}\n"))
	c := testConnector(socket)
	c.euid = 0
	rc, out, errText := connectOnce(c, strings.NewReader("{}"))
	if rc != ConnectRefused || out != "" || !strings.Contains(errText, "never as root") {
		t.Errorf("root: %d, %q, %q", rc, out, errText)
	}
	select {
	case <-got:
		t.Error("root's request reached the core")
	case <-time.After(100 * time.Millisecond):
	}
}

// The forced command is the whole command: the arguments after --connect and SSH_ORIGINAL_COMMAND change nothing, and
// the request is what came on stdin.
func TestConnectIgnoresTheEnvironmentAndTheArguments(t *testing.T) {
	for _, args := range [][]string{{"--connect"}, {"--connect", "--socket"}, {"--connect", "--dir", "/tmp", "x"}} {
		if !connecting(args) {
			t.Errorf("%v is not --connect", args)
		}
	}
	for _, args := range [][]string{nil, {"--socket", "--connect"}, {"connect"}} {
		if connecting(args) {
			t.Errorf("%v is --connect", args)
		}
	}
	t.Setenv("SSH_ORIGINAL_COMMAND", `{"verb":"programs.list","params":{}}`)
	t.Setenv("DARBAN_SOCKET", filepath.Join(t.TempDir(), "elsewhere.sock"))
	socket, got := fakeCore(t, []byte("{}\n"))
	if rc, _, _ := connectOnce(testConnector(socket), strings.NewReader(`{"verb":"hello","params":{}}`)); rc != ConnectAnswered {
		t.Errorf("connect: %d", rc)
	}
	if sent := <-got; string(sent) != `{"verb":"hello","params":{}}` {
		t.Errorf("the core was given %q", sent)
	}
	if systemConnector().socket != SocketPath {
		t.Error("the socket is not the fixed one")
	}
}

// A reader that went away cuts the answer, and the exit status says so.
func TestConnectWhenTheReaderGoesAway(t *testing.T) {
	socket, _ := fakeCore(t, []byte(`{"status":"ok"}`+"\n"))
	r, w := io.Pipe()
	r.Close()
	var errText bytes.Buffer
	if rc := connect(testConnector(socket), strings.NewReader("{}"), w, &errText); rc != ConnectCut {
		t.Errorf("a reader that went away: %d", rc)
	}
}

// A peer of the socket that sends nothing, or reads nothing, holds no process for ever; the request is refused in the
// response, as any other that is not whole.
func TestASocketPeerThatSendsNothingIsLetGo(t *testing.T) {
	f := newFixture(t)
	f.Handlers = handlers
	peer := fakeProcess()
	peer.peer = func() (int, bool, error) { return 998, true, nil }
	peer.request, peer.stall = 200*time.Millisecond, 200*time.Millisecond
	r, w := io.Pipe()
	defer w.Close()
	go w.Write([]byte(`{"verb":"whoami"`))
	done := make(chan v1.Response, 1)
	go func() {
		_, resp, _ := runAPI(peer, f.paths(), []string{"--socket"}, r)
		done <- resp
	}()
	select {
	case resp := <-done:
		if resp.Code != code(t, "bad_request") || !strings.Contains(resp.Detail, "no whole request") {
			t.Errorf("a request that never ends: %+v", resp)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a peer that sends nothing holds the process")
	}
	// One that reads nothing: the response waits for it only as long as the stall.
	_, stuck := io.Pipe()
	var errText bytes.Buffer
	finished := make(chan int, 1)
	go func() {
		finished <- run(peer, f.paths(), []string{"--socket"}, strings.NewReader(`{"verb":"hello","params":{}}`), stuck, &errText)
	}()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("a peer that reads nothing holds the process")
	}
}

func TestReadAndWriteWithin(t *testing.T) {
	data, err := readWithin(strings.NewReader("abc"), 10, time.Second)
	if err != nil || string(data) != "abc" {
		t.Errorf("read: %q, %v", data, err)
	}
	if data, _ := readWithin(strings.NewReader("abcdef"), 4, 0); string(data) != "abcd" {
		t.Errorf("read at most: %q", data)
	}
	var b bytes.Buffer
	big := bytes.Repeat([]byte("x"), 3*responsePart+7)
	if err := writeWithin(&b, big, time.Second); err != nil || !bytes.Equal(b.Bytes(), big) {
		t.Errorf("write in parts: %d bytes, %v", b.Len(), err)
	}
}
