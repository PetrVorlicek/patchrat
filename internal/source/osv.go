package source

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// osvWorkers is how many advisory files are downloaded at once.
const osvWorkers = 8

// osvOldStop ends the download of an ID series after this many old advisories
// in a row. See fetchOSV.
const osvOldStop = 20

type osvCandidate struct {
	id string
	ts time.Time // modified time from the index
}

// fetchOSV finds advisories published since opt.Since in an OSV bucket folder.
//
// The folder's modified_id.csv lists every record as "modified,id", newest
// first. "Modified" is not "new": OSV sometimes re-stamps a whole ecosystem at
// once. So candidates (modified since opt.Since) are grouped into ID series
// (USN-####-#, SUSE-SU-####:####-#, ...), each series is downloaded from the
// highest number down, and a series stops after osvOldStop advisories in a row
// that were published before opt.Since. Follow-up advisories (an ID whose last
// number is above 1, like USN-8549-2) can come out long after their first
// release, so they form their own series that is always downloaded in full.
// IDs found to be old are returned in Result.Old so later runs never download
// them again.
func fetchOSV(ctx context.Context, c *http.Client, s Source, opt Options) (Result, error) {
	base := strings.TrimRight(s.URL, "/")
	cands, changed, err := osvIndex(ctx, c, base+"/modified_id.csv", s.IDPrefixes, opt)
	if err != nil {
		return Result{}, err
	}

	res := Result{Changed: changed, Old: map[string]time.Time{}}
	var errs []error
	for _, series := range osvSeries(cands) {
		stop := osvOldStop
		if series.followUps {
			stop = len(series.cands) + 1 // never stop early
		}
		streak := 0
		for start := 0; start < len(series.cands) && streak < stop; start += osvWorkers {
			chunk := series.cands[start:min(start+osvWorkers, len(series.cands))]
			items, oks, cerrs := fetchOSVChunk(ctx, c, base, chunk)
			for i, cd := range chunk {
				switch {
				case cerrs[i] != nil:
					errs = append(errs, cerrs[i])
				case !oks[i] || items[i].Published.Before(opt.Since): // withdrawn or old
					res.Old[cd.id] = cd.ts
					streak++
				default:
					res.Items = append(res.Items, items[i])
					streak = 0
				}
				if streak >= stop {
					break
				}
			}
			if opt.Limit > 0 && len(res.Items) >= opt.Limit {
				break
			}
		}
		if opt.Limit > 0 && len(res.Items) >= opt.Limit {
			break
		}
	}
	if len(errs) > 0 {
		return res, fmt.Errorf("%d advisories failed to download, first: %w", len(errs), errs[0])
	}
	return res, nil
}

// fetchOSVChunk downloads a few records in parallel; results keep chunk order.
func fetchOSVChunk(ctx context.Context, c *http.Client, base string, chunk []osvCandidate) ([]Item, []bool, []error) {
	items, oks, errs := make([]Item, len(chunk)), make([]bool, len(chunk)), make([]error, len(chunk))
	var wg sync.WaitGroup
	for i, cd := range chunk {
		wg.Add(1)
		go func() {
			defer wg.Done()
			items[i], oks[i], errs[i] = fetchOSVRecord(ctx, c, base+"/"+cd.id+".json")
		}()
	}
	wg.Wait()
	return items, oks, errs
}

var digitsRx = regexp.MustCompile(`\d+`)

type osvSeriesGroup struct {
	cands     []osvCandidate
	followUps bool
}

// osvSeries groups candidates by ID shape (digits removed) and by whether they
// are follow-ups, and sorts each group by its numbers, highest first. Groups
// come in a stable order.
func osvSeries(cands []osvCandidate) []osvSeriesGroup {
	groups := map[string][]osvCandidate{}
	for _, cd := range cands {
		k := digitsRx.ReplaceAllString(cd.id, "#")
		if isFollowUp(cd.id) {
			k += " follow-up"
		}
		groups[k] = append(groups[k], cd)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]osvSeriesGroup, 0, len(keys))
	for _, k := range keys {
		g := groups[k]
		sort.SliceStable(g, func(i, j int) bool { return compareNums(idNums(g[i].id), idNums(g[j].id)) > 0 })
		out = append(out, osvSeriesGroup{cands: g, followUps: strings.HasSuffix(k, " follow-up")})
	}
	return out
}

// isFollowUp reports whether id ends in "-N" with N > 1 (USN-8549-2, DSA-6012-3).
func isFollowUp(id string) bool {
	i := strings.LastIndexByte(id, '-')
	if i < 0 {
		return false
	}
	n, err := strconv.Atoi(id[i+1:])
	return err == nil && n > 1
}

func idNums(id string) []int {
	var n []int
	for _, d := range digitsRx.FindAllString(id, -1) {
		v, _ := strconv.Atoi(d)
		n = append(n, v)
	}
	return n
}

func compareNums(a, b []int) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] - b[i]
		}
	}
	return len(a) - len(b)
}

// osvIndex streams the index down to opt.Since. It returns the candidates to
// download (skipping cached, unchanged items and known-old IDs) and how many
// entries changed in the window in all.
func osvIndex(ctx context.Context, c *http.Client, url string, prefixes []string, opt Options) ([]osvCandidate, int, error) {
	body, err := get(ctx, c, url)
	if err != nil {
		return nil, 0, err
	}
	defer body.Close()

	var cands []osvCandidate
	changed := 0
	sc := bufio.NewScanner(body)
	for sc.Scan() {
		ts, id, ok := strings.Cut(strings.TrimSpace(sc.Text()), ",")
		if !ok {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return nil, 0, fmt.Errorf("%s: bad timestamp %q", url, ts)
		}
		if t.Before(opt.Since) {
			break // the index is sorted newest first
		}
		if !hasPrefix(id, prefixes) {
			continue
		}
		changed++
		if _, old := opt.Old[id]; old {
			continue
		}
		if k, seen := opt.Known[id]; seen && !t.After(k) {
			continue
		}
		cands = append(cands, osvCandidate{id, t})
	}
	return cands, changed, sc.Err()
}

func hasPrefix(id string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, p := range prefixes {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

// osvRecord is the part of the OSV schema patchrat uses.
type osvRecord struct {
	ID        string    `json:"id"`
	Summary   string    `json:"summary"`
	Details   string    `json:"details"`
	Aliases   []string  `json:"aliases"`
	Upstream  []string  `json:"upstream"`
	Related   []string  `json:"related"`
	Published time.Time `json:"published"`
	Modified  time.Time `json:"modified"`
	Withdrawn string    `json:"withdrawn"`
	Severity  []struct {
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		DatabaseSpecific struct {
			CVEsMap struct { // Ubuntu: per-CVE severities
				CVEs []struct {
					Severity []struct {
						Score string `json:"score"`
					} `json:"severity"`
				} `json:"cves"`
			} `json:"cves_map"`
		} `json:"database_specific"`
	} `json:"affected"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
}

func fetchOSVRecord(ctx context.Context, c *http.Client, url string) (Item, bool, error) {
	body, err := get(ctx, c, url)
	if err != nil {
		return Item{}, false, err
	}
	defer body.Close()
	var r osvRecord
	if err := json.NewDecoder(body).Decode(&r); err != nil {
		return Item{}, false, fmt.Errorf("%s: %w", url, err)
	}
	it, ok := r.item()
	return it, ok, nil
}

// item converts r; ok is false for withdrawn records.
func (r osvRecord) item() (Item, bool) {
	if r.Withdrawn != "" {
		return Item{}, false
	}
	it := Item{
		ID:        r.ID,
		Title:     r.Summary,
		Summary:   firstLine(r.Details, 300),
		Published: r.Published,
		Modified:  r.Modified,
		URL:       "https://osv.dev/vulnerability/" + r.ID,
	}
	seen := map[string]bool{r.ID: true}
	for _, a := range append(append(append([]string{}, r.Aliases...), r.Upstream...), r.Related...) {
		if !seen[a] {
			seen[a] = true
			it.Aliases = append(it.Aliases, a)
		}
	}
	sev := map[string]bool{}
	addSev := func(score string) {
		if score != "" && !sev[score] {
			sev[score] = true
			it.Severity = append(it.Severity, score)
		}
	}
	for _, s := range r.Severity {
		addSev(s.Score)
	}
	for _, a := range r.Affected {
		for _, c := range a.DatabaseSpecific.CVEsMap.CVEs {
			for _, s := range c.Severity {
				addSev(s.Score)
			}
		}
	}
	for _, ref := range r.References {
		if ref.Type == "ADVISORY" {
			it.URL = ref.URL
			break
		}
	}
	for _, a := range r.Affected {
		af := Affected{Ecosystem: a.Package.Ecosystem, Package: a.Package.Name}
		for _, rg := range a.Ranges {
			for _, ev := range rg.Events {
				if f := ev["fixed"]; f != "" {
					af.Fixed = append(af.Fixed, f)
				}
			}
		}
		if af.Package != "" {
			it.Affected = append(it.Affected, af)
		}
	}
	return it, true
}

func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "\n\n"); i >= 0 {
		s = s[:i]
	}
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}
