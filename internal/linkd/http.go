//go:build linux

package linkd

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// The HTTP of this service is the one of Python's http.server, which it replaces: HTTP/1.0, one request a
// connection, the same status lines and headers. A request is read whole, headers and body, before the deadline of
// its connection (F-M02); the body is never needed, so it is never read.

const (
	// The request line and every header together, their line ends included. Counted as it arrives, so nothing beyond it is
	// kept. The memory limits of systemd/darban-links.service are worked out from it.
	maxRequest = 16384
	maxHeaders = 100
	// A text of the request in an error page is cut after this many bytes.
	maxQuoted = 200
)

type request struct {
	method, target, version string
	simple                  bool              // HTTP/0.9: the answer is the body alone
	headers                 map[string]string // only those of usedHeaders
}

// usedHeaders are the headers an answer depends on, in lower case. Every other one is read, counted and dropped.
var usedHeaders = map[string]bool{"accept-language": true, "host": true, "user-agent": true}

// header is the first value given for a name, as Python's message.get gives it.
func (r *request) header(name string) string { return r.headers[strings.ToLower(name)] }

// statusError is a request this service answers with an error page, as Python's send_error does.
type statusError struct {
	code    int
	message string
}

func (e *statusError) Error() string { return e.message }

// errNoRequest is a connection that closed, or sent an empty line, before any request: it gets no answer.
var errNoRequest = errors.New("no request")

var reasons = map[int]string{
	200: "OK",
	400: "Bad Request",
	410: "Gone",
	414: "Request-URI Too Long",
	431: "Request Header Fields Too Large",
	501: "Not Implemented",
	505: "HTTP Version Not Supported",
}

var explanations = map[int]string{
	400: "Bad request syntax or unsupported method.",
	414: "The URI is too long.",
	431: "The server refused this request because the request header fields are too large.",
	501: "Server does not support this operation.",
	505: "Cannot fulfill request.",
}

// readLine reads one line, with its end, and takes its length from left, the bytes the request may still have. tooLong is
// set for a line longer than that, of which nothing is returned.
func readLine(r *bufio.Reader, left *int) (line []byte, tooLong bool, err error) {
	for {
		part, err := r.ReadSlice('\n')
		if len(part) > *left {
			return nil, true, nil
		}
		*left -= len(part)
		line = append(line, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		return line, false, err
	}
}

func readRequest(r *bufio.Reader) (*request, error) {
	left := maxRequest
	raw, tooLong, err := readLine(r, &left)
	if tooLong {
		return nil, &statusError{414, "Request-URI Too Long"}
	}
	if len(raw) == 0 || (err != nil && err != io.EOF) {
		return nil, errNoRequest
	}
	words := strings.Fields(latin1(strings.TrimRight(string(raw), "\r\n")))
	if len(words) == 0 {
		return nil, errNoRequest
	}
	req := &request{headers: map[string]string{}}
	switch len(words) {
	case 3:
		req.version = words[2]
		major, minor, ok := strings.Cut(strings.TrimPrefix(req.version, "HTTP/"), ".")
		if !strings.HasPrefix(req.version, "HTTP/") || !ok || !isDigits(major) || !isDigits(minor) ||
			len(major) > 10 || len(minor) > 10 {
			return nil, &statusError{400, fmt.Sprintf("Bad request version (%s)", quoted(req.version))}
		}
		if n, _ := strconv.Atoi(major); n >= 2 {
			return nil, &statusError{505, fmt.Sprintf("Invalid HTTP version (%s)", strings.TrimPrefix(req.version, "HTTP/"))}
		}
	case 2:
		req.simple = true
		if words[0] != "GET" {
			return nil, &statusError{400, fmt.Sprintf("Bad HTTP/0.9 request type (%s)", quoted(words[0]))}
		}
	default:
		return nil, &statusError{400, "Bad request syntax"}
	}
	req.method, req.target = words[0], words[1]
	// A path that starts with // is taken as one that starts with /, as Python does.
	if strings.HasPrefix(req.target, "//") {
		req.target = "/" + strings.TrimLeft(req.target, "/")
	}
	for count := 0; ; count++ {
		line, tooLong, err := readLine(r, &left)
		if tooLong {
			return nil, &statusError{431, "Request Header Fields Too Large"}
		}
		// The deadline, or a connection that failed, ends a request that is not whole: it gets no answer.
		if err != nil && err != io.EOF {
			return nil, errNoRequest
		}
		line = bytes.TrimRight(line, "\r\n")
		if len(line) == 0 {
			break
		}
		if count >= maxHeaders {
			return nil, &statusError{431, "Too many headers"}
		}
		if name, value, ok := bytes.Cut(line, []byte(":")); ok {
			if key := strings.ToLower(string(name)); usedHeaders[key] {
				if _, seen := req.headers[key]; !seen {
					req.headers[key] = string(bytes.Trim(value, " \t"))
				}
			}
		}
		if err == io.EOF {
			break
		}
	}
	return req, nil
}

// quoted is a text of the request, in quotes, for an error page.
func quoted(s string) string {
	if len(s) > maxQuoted {
		s = strings.ToValidUTF8(s[:maxQuoted], "") + "..."
	}
	return strconv.Quote(s)
}

const dateFormat = "Mon, 02 Jan 2006 15:04:05 GMT"

type header struct{ name, value string }

// response is the whole answer, written at once.
func response(req *request, code int, headers []header, body []byte) []byte {
	var b bytes.Buffer
	if req == nil || !req.simple {
		fmt.Fprintf(&b, "HTTP/1.0 %d %s\r\n", code, reasons[code])
		b.WriteString("Server: darban\r\n")
		b.WriteString("Date: " + time.Now().UTC().Format(dateFormat) + "\r\n")
		for _, h := range headers {
			b.WriteString(h.name + ": " + h.value + "\r\n")
		}
		b.WriteString("\r\n")
	}
	b.Write(body)
	return b.Bytes()
}

func errorResponse(req *request, e *statusError) []byte {
	body := fmt.Sprintf("<!DOCTYPE HTML>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n"+
		"        <title>Error response</title>\n    </head>\n    <body>\n        <h1>Error response</h1>\n"+
		"        <p>Error code: %d</p>\n        <p>Message: %s.</p>\n"+
		"        <p>Error code explanation: %d - %s</p>\n    </body>\n</html>\n",
		e.code, htmlEscape(e.message), e.code, explanations[e.code])
	return response(req, e.code, []header{
		{"Connection", "close"},
		{"Content-Type", "text/html;charset=utf-8"},
		{"Content-Length", strconv.Itoa(len(body))},
	}, []byte(body))
}

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;").Replace(s)
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
