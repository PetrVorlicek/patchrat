package match

import (
	"math"
	"strings"
)

// Severity levels. Unknown sorts lowest but is never hidden by a filter.
const (
	Unknown = iota
	Low
	Medium
	High
	Critical
)

var levelNames = []string{"unknown", "low", "medium", "high", "critical"}

// LevelName returns the name of a level.
func LevelName(l int) string { return levelNames[l] }

// ParseLevel turns "high" into High; anything else is Unknown.
func ParseLevel(s string) int {
	for i, n := range levelNames {
		if n == strings.ToLower(s) {
			return i
		}
	}
	return Unknown
}

// Level returns the highest severity among scores: words used by distros
// ("medium", "important") and CVSS v3 vectors. CVSS v4 vectors are skipped.
func Level(scores []string) int {
	best := Unknown
	for _, s := range scores {
		if l := level(s); l > best {
			best = l
		}
	}
	return best
}

func level(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "negligible", "low":
		return Low
	case "medium", "moderate":
		return Medium
	case "high", "important":
		return High
	case "critical":
		return Critical
	}
	if strings.HasPrefix(s, "CVSS:3.") {
		score, ok := cvss3(s)
		if !ok {
			return Unknown
		}
		switch {
		case score >= 9:
			return Critical
		case score >= 7:
			return High
		case score >= 4:
			return Medium
		case score > 0:
			return Low
		}
	}
	return Unknown
}

// cvss3 computes the CVSS v3.x base score of a vector.
func cvss3(vector string) (float64, bool) {
	m := map[string]string{}
	for _, part := range strings.Split(vector, "/")[1:] {
		k, v, ok := strings.Cut(part, ":")
		if ok {
			m[k] = v
		}
	}
	w := map[string]map[string]float64{
		"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
		"AC": {"L": 0.77, "H": 0.44},
		"UI": {"N": 0.85, "R": 0.62},
		"C":  {"H": 0.56, "L": 0.22, "N": 0},
		"I":  {"H": 0.56, "L": 0.22, "N": 0},
		"A":  {"H": 0.56, "L": 0.22, "N": 0},
	}
	get := func(k string) (float64, bool) { v, ok := w[k][m[k]]; return v, ok }
	av, ok1 := get("AV")
	ac, ok2 := get("AC")
	ui, ok3 := get("UI")
	c, ok4 := get("C")
	i, ok5 := get("I")
	a, ok6 := get("A")
	changed := m["S"] == "C"
	pr, ok7 := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[m["PR"]]
	if changed {
		pr, ok7 = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}[m["PR"]]
	}
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) || (m["S"] != "U" && m["S"] != "C") {
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0, true
	}
	exploit := 8.22 * av * ac * pr * ui
	if changed {
		return roundUp(math.Min(1.08*(impact+exploit), 10)), true
	}
	return roundUp(math.Min(impact+exploit, 10)), true
}

func roundUp(x float64) float64 {
	n := int(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return (math.Floor(float64(n)/10000) + 1) / 10
}
