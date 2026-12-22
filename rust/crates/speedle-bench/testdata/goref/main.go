// goref is the Go reference side of the speedle-bench differential harness.
// It lives under testdata/ so `go build ./...` and `go test ./...` ignore it.
//
//	goref parse                       stdin: [{kind,text}]      -> stdout: [{ok,err,value}]
//	goref eval --store F              stdin: [RequestContext]   -> stdout: [{allowed,reason,err,roles,perms}]
//	goref bench --workload W --kind K --iters N --threads T --dir D
//
// K is one of parse, eval, store-create, store-get, store-list, store-delete.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/teramoby/speedle-plus/api/ads"
	"github.com/teramoby/speedle-plus/api/pms"
	"github.com/teramoby/speedle-plus/pkg/eval"
	"github.com/teramoby/speedle-plus/pkg/pdl"
	filestore "github.com/teramoby/speedle-plus/pkg/store/file"
)

type parseIn struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

type parseOut struct {
	OK    bool        `json:"ok"`
	Err   string      `json:"err,omitempty"`
	Value interface{} `json:"value,omitempty"`
}

type evalOut struct {
	Allowed bool        `json:"allowed"`
	Reason  int32       `json:"reason"`
	Err     bool        `json:"err"`
	Roles   []string    `json:"roles"`
	Perms   interface{} `json:"perms"`
}

type workload struct {
	Store       pms.PolicyStore      `json:"store"`
	Cases       []ads.RequestContext `json:"cases"`
	Parse       []parseIn            `json:"parse"`
	NewPolicies []pms.Policy         `json:"newPolicies"`
	Service     string               `json:"service"`
	PolicyIDs   []string             `json:"policyIds"`
}

func main() {
	if len(os.Args) < 2 {
		fail("usage: goref parse|eval|bench")
	}
	switch os.Args[1] {
	case "parse":
		doParse()
	case "eval":
		doEval(os.Args[2:])
	case "bench":
		doBench(os.Args[2:])
	default:
		fail("unknown command " + os.Args[1])
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(2)
}

func must(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func parseOne(in parseIn) parseOut {
	if in.Kind == "rolepolicy" {
		p, _, err := pdl.ParseRolePolicy(in.Text, "")
		if err != nil {
			return parseOut{Err: err.Error()}
		}
		return parseOut{OK: true, Value: p}
	}
	p, _, err := pdl.ParsePolicy(in.Text, "")
	if err != nil {
		return parseOut{Err: err.Error()}
	}
	return parseOut{OK: true, Value: p}
}

func doParse() {
	var ins []parseIn
	data, err := io.ReadAll(os.Stdin)
	must(err)
	must(json.Unmarshal(data, &ins))
	outs := make([]parseOut, len(ins))
	for i, in := range ins {
		outs[i] = parseOne(in)
	}
	must(json.NewEncoder(os.Stdout).Encode(outs))
}

func evalOne(ev ads.PolicyEvaluator, c ads.RequestContext) evalOut {
	allowed, reason, err := ev.IsAllowed(c)
	out := evalOut{Allowed: allowed, Reason: int32(reason), Err: err != nil}
	roles, _ := ev.GetAllGrantedRoles(c)
	sort.Strings(roles)
	out.Roles = roles
	perms, _ := ev.GetAllGrantedPermissions(c)
	out.Perms = perms
	return out
}

func doEval(args []string) {
	fs := flag.NewFlagSet("eval", flag.ExitOnError)
	storePath := fs.String("store", "", "policy store file")
	must(fs.Parse(args))
	var cases []ads.RequestContext
	data, err := io.ReadAll(os.Stdin)
	must(err)
	must(json.Unmarshal(data, &cases))
	ev, err := eval.NewFromFile(*storePath, false)
	must(err)
	outs := make([]evalOut, len(cases))
	for i, c := range cases {
		outs[i] = evalOne(ev, c)
	}
	must(json.NewEncoder(os.Stdout).Encode(outs))
}

type stats struct {
	Ops       int     `json:"ops"`
	Threads   int     `json:"threads"`
	Secs      float64 `json:"secs"`
	OpsPerSec float64 `json:"ops_per_sec"`
	MinNs     int64   `json:"min_ns"`
	MeanNs    int64   `json:"mean_ns"`
	P50Ns     int64   `json:"p50_ns"`
	P95Ns     int64   `json:"p95_ns"`
	P99Ns     int64   `json:"p99_ns"`
	MaxNs     int64   `json:"max_ns"`
}

func summarize(lat []int64, threads int, wall time.Duration) stats {
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	n := len(lat)
	var sum int64
	for _, l := range lat {
		sum += l
	}
	pct := func(p float64) int64 {
		idx := int(float64(n)*p+0.999999) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		return lat[idx]
	}
	return stats{
		Ops: n, Threads: threads, Secs: wall.Seconds(), OpsPerSec: float64(n) / wall.Seconds(),
		MinNs: lat[0], MeanNs: sum / int64(n), P50Ns: pct(0.50), P95Ns: pct(0.95), P99Ns: pct(0.99), MaxNs: lat[n-1],
	}
}

// runPar runs op(i) iters times split over threads, timing every call.
func runPar(iters, threads int, op func(i int)) stats {
	lat := make([]int64, iters)
	var wg sync.WaitGroup
	start := time.Now()
	for t := 0; t < threads; t++ {
		wg.Add(1)
		go func(t int) {
			defer wg.Done()
			for i := t; i < iters; i += threads {
				s := time.Now()
				op(i)
				lat[i] = time.Since(s).Nanoseconds()
			}
		}(t)
	}
	wg.Wait()
	return summarize(lat, threads, time.Since(start))
}

func doBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	wpath := fs.String("workload", "", "workload JSON")
	kind := fs.String("kind", "", "benchmark kind")
	iters := fs.Int("iters", 1000, "operations")
	threads := fs.Int("threads", 1, "threads")
	dir := fs.String("dir", os.TempDir(), "scratch dir")
	must(fs.Parse(args))
	data, err := os.ReadFile(*wpath)
	must(err)
	var w workload
	must(json.Unmarshal(data, &w))

	var st stats
	switch *kind {
	case "parse":
		for i := 0; i < *iters/10+1; i++ { // warm-up
			parseOne(w.Parse[i%len(w.Parse)])
		}
		st = runPar(*iters, *threads, func(i int) { parseOne(w.Parse[i%len(w.Parse)]) })
	case "eval":
		path := filepath.Join(*dir, "go-eval-store.json")
		must(os.WriteFile(path, data2store(data), 0o644))
		ev, err := eval.NewFromFile(path, false)
		must(err)
		for i := 0; i < *iters/10+1; i++ {
			ev.IsAllowed(w.Cases[i%len(w.Cases)])
		}
		st = runPar(*iters, *threads, func(i int) { ev.IsAllowed(w.Cases[i%len(w.Cases)]) })
	default:
		st = benchStore(*kind, *dir, data, &w, *iters)
	}
	must(json.NewEncoder(os.Stdout).Encode(st))
}

func data2store(workloadJSON []byte) []byte {
	var raw struct {
		Store json.RawMessage `json:"store"`
	}
	must(json.Unmarshal(workloadJSON, &raw))
	return raw.Store
}

func benchStore(kind, dir string, data []byte, w *workload, iters int) stats {
	path := filepath.Join(dir, "go-store-"+kind+".json")
	must(os.WriteFile(path, data2store(data), 0o644))
	s := &filestore.Store{FileLocation: path}
	svc := w.Service
	switch kind {
	case "store-create":
		return runPar(iters, 1, func(i int) {
			p := w.NewPolicies[i%len(w.NewPolicies)]
			_, err := s.CreatePolicy(svc, &p)
			must(err)
		})
	case "store-get":
		return runPar(iters, 1, func(i int) {
			_, err := s.GetPolicy(svc, w.PolicyIDs[i%len(w.PolicyIDs)])
			must(err)
		})
	case "store-list":
		return runPar(iters, 1, func(i int) {
			_, err := s.ListAllPolicies(svc, "")
			must(err)
		})
	case "store-delete":
		n := iters
		if n > len(w.PolicyIDs) {
			n = len(w.PolicyIDs)
		}
		return runPar(n, 1, func(i int) { must(s.DeletePolicy(svc, w.PolicyIDs[i])) })
	}
	fail("unknown bench kind " + kind)
	return stats{}
}
