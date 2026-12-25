// Command measure is a prototype for measuring only: it is on no branch that is merged.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/MohZeh/Darban-VPN/internal/eventlog"
	"github.com/MohZeh/Darban-VPN/internal/ledger"
	"github.com/MohZeh/Darban-VPN/internal/strictjson"
)

type session struct {
	Boot  string `json:"boot"`
	Since int64  `json:"since"`
	Bytes uint64 `json:"bytes"`
}
type usage struct {
	Format   int                          `json:"format"`
	User     string                       `json:"user"`
	Since    int64                        `json:"since"`
	Resets   int64                        `json:"resets"`
	Used     map[string]uint64            `json:"used"`
	Sessions map[string][]session         `json:"sessions"`
	Days     map[string]map[string]uint64 `json:"days"`
}

func one(n, days int) usage {
	id := fmt.Sprintf("%032x", n)
	u := usage{Format: 1, User: id, Since: 1796077800, Resets: 1798669800, Used: map[string]uint64{}, Sessions: map[string][]session{}, Days: map[string]map[string]uint64{}}
	for p := range 2 {
		cn := fmt.Sprintf("k7m2p9xq4tw8%04d", n*2+p)
		u.Used[cn] = 123456789012
		for s := range 4 {
			u.Sessions[cn] = append(u.Sessions[cn], session{"0f0e0d0c-0b0a-0908-0706-050403020100", 1796077800 + int64(s), 734003200})
		}
		d := map[string]uint64{}
		for i := range days {
			d[strconv.Itoa(20261201+i)] = 9876543210
		}
		u.Days[cn] = d
	}
	return u
}

func timed(what string, runs int, f func()) {
	best, sum := time.Duration(1<<62), time.Duration(0)
	for range runs {
		t := time.Now()
		f()
		d := time.Since(t)
		best, sum = min(best, d), sum+d
	}
	fmt.Printf("GO: %s: best %.1f ms, mean %.1f ms (%d runs)\n", what, best.Seconds()*1000, sum.Seconds()*1000/float64(runs), runs)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	dir := os.Args[2]
	must(os.MkdirAll(dir, 0o700))
	switch os.Args[1] {
	case "store":
		for _, days := range []int{0, 30} {
			var data [][]byte
			for n := range 1000 {
				b, err := json.Marshal(one(n, days))
				must(err)
				data = append(data, append(b, '\n'))
			}
			path := func(n int) string { return filepath.Join(dir, fmt.Sprintf("%032x.json", n)) }
			fmt.Printf("GO: a file with %d days is %d bytes\n", days, len(data[0]))
			timed(fmt.Sprintf("253 files, one after the other, %d days", days), 5, func() {
				for n := range 253 {
					must(ledger.Write(path(n), data[n]))
				}
			})
			timed(fmt.Sprintf("253 files, 16 at a time, %d days", days), 5, func() {
				var wg sync.WaitGroup
				ch := make(chan int)
				for range 16 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for n := range ch {
							must(ledger.Write(path(n), data[n]))
						}
					}()
				}
				for n := range 253 {
					ch <- n
				}
				close(ch)
				wg.Wait()
			})
			for n := range 1000 {
				must(os.WriteFile(path(n), data[n], 0o600))
			}
			timed(fmt.Sprintf("read and check 1000 files, %d days", days), 5, func() {
				for n := range 1000 {
					b, _, err := ledger.ReadFile(path(n), 1<<20)
					must(err)
					var u usage
					must(strictjson.Decode(b, &u))
				}
			})
			var all []byte
			for _, d := range data {
				all = append(all, d...)
			}
			timed(fmt.Sprintf("one file of 1000 users, %d bytes", len(all)), 5, func() { must(ledger.Write(filepath.Join(dir, "all"), all)) })
		}
	case "log-fill": // a log of n events
		n, _ := strconv.Atoi(os.Args[3])
		f, err := os.Create(filepath.Join(dir, eventlog.File))
		must(err)
		for i := range n {
			fmt.Fprintf(f, `{"seq":%d,"time":1796077800,"kind":"connected","node":"local","engine":"openvpn","user":"%032x","profile":"scale-0001"}`+"\n", i+1, i)
		}
		must(f.Close())
	case "log-many": // 253 events with one read of the log and one sync: what a batch would do
		n, _ := strconv.Atoi(os.Args[3])
		timed(fmt.Sprintf("a batch of %d events, one read of the log and one sync", n), 5, func() {
			l := &eventlog.Log{Dir: dir}
			e, err := l.Append("connected", "", "scale-0001", "")
			must(err)
			f, err := os.OpenFile(filepath.Join(dir, eventlog.File), os.O_APPEND|os.O_WRONLY, 0o600)
			must(err)
			for range n - 1 {
				e.Seq++
				b, _ := json.Marshal(e)
				f.Write(append(b, '\n'))
			}
			must(f.Sync())
			must(f.Close())
		})
	}
}
