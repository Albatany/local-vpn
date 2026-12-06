package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// Point is a WGS84 coordinate in decimal degrees.
type Point struct{ Lat, Lon float64 }

const (
	// EarthRadiusKM is the IUGG mean Earth radius; Haversine error vs. the
	// ellipsoid stays below 0.5%, finer than city-level coordinates.
	EarthRadiusKM = 6371.0088
	// MaxRadiusKM is half of Earth's circumference: every point is inside it.
	MaxRadiusKM = 20038.0
)

// Haversine returns the great-circle distance between a and b in km.
func Haversine(a, b Point) float64 {
	rad := math.Pi / 180
	dLat := (b.Lat - a.Lat) * rad
	dLon := (b.Lon - a.Lon) * rad
	h := math.Pow(math.Sin(dLat/2), 2) + math.Cos(a.Lat*rad)*math.Cos(b.Lat*rad)*math.Pow(math.Sin(dLon/2), 2)
	return 2 * EarthRadiusKM * math.Asin(math.Min(1, math.Sqrt(h)))
}

// ParseCoords parses "lat,lon". ok reports whether s looks like coordinates at
// all (so callers can fall back to a city lookup); err reports invalid values.
func ParseCoords(s string) (p Point, ok bool, err error) {
	parts := strings.Split(s, ",")
	if len(parts) != 2 {
		return Point{}, false, nil
	}
	lat, err1 := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64)
	lon, err2 := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64)
	if err1 != nil || err2 != nil {
		return Point{}, false, nil
	}
	if math.IsNaN(lat) || math.IsNaN(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		return Point{}, true, fmt.Errorf("invalid coordinates %q: latitude must be -90..90 and longitude -180..180", s)
	}
	return Point{lat, lon}, true, nil
}

var ambiguousThousands = regexp.MustCompile(`^\d+\.\d{3}$`)

// ParseRadius parses a radius in km such as "500", "12.5" or "500 km".
func ParseRadius(s string) (float64, error) {
	v := strings.TrimSpace(s)
	if l := strings.ToLower(v); strings.HasSuffix(l, "km") {
		v = strings.TrimSpace(v[:len(v)-2])
	}
	if strings.Contains(v, ",") {
		return 0, fmt.Errorf("invalid radius %q: do not use separators, write 1000 for one thousand", s)
	}
	if ambiguousThousands.MatchString(v) {
		return 0, fmt.Errorf("ambiguous radius %q: write 1000 for one thousand, or 1.0 for one", s)
	}
	r, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(r) || math.IsInf(r, 0) {
		return 0, fmt.Errorf("invalid radius %q: expected a number of kilometres", s)
	}
	if r <= 0 || r > MaxRadiusKM {
		return 0, fmt.Errorf("invalid radius %q: must be greater than 0 and at most %.0f km", s, MaxRadiusKM)
	}
	return r, nil
}

// Place is a populated place from the embedded GeoNames extract.
type Place struct {
	Name, Country string
	Point         Point
	Population    int
}

var ErrCityNotFound = errors.New("city not found")

//go:embed data/cities.tsv.gz
var citiesGz []byte

type cityRow struct {
	Place
	name, ascii string // normalized for matching
}

var (
	citiesOnce sync.Once
	cities     []cityRow
	citiesErr  error
)

func loadCities() {
	zr, err := gzip.NewReader(bytes.NewReader(citiesGz))
	if err != nil {
		citiesErr = err
		return
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		c := strings.Split(sc.Text(), "\t")
		if len(c) != 6 {
			continue
		}
		lat, err1 := strconv.ParseFloat(c[3], 64)
		lon, err2 := strconv.ParseFloat(c[4], 64)
		if err1 != nil || err2 != nil {
			continue
		}
		pop, _ := strconv.Atoi(c[5])
		row := cityRow{Place: Place{Name: c[0], Country: c[2], Point: Point{lat, lon}, Population: pop}, name: normalize(c[0])}
		if c[1] != "" {
			row.ascii = normalize(c[1])
		}
		cities = append(cities, row)
	}
	citiesErr = sc.Err()
}

func normalize(s string) string { return strings.Join(strings.Fields(strings.ToLower(s)), " ") }

// LookupCity resolves "City" or "City, CC" offline. Exact name matches win
// over word-prefix matches ("Jambi" -> "Jambi City"); ties go to the most
// populous place.
func LookupCity(query string) (Place, error) {
	citiesOnce.Do(loadCities)
	if citiesErr != nil {
		return Place{}, fmt.Errorf("city database: %w", citiesErr)
	}
	q, cc := normalize(query), ""
	if i := strings.LastIndex(q, ","); i >= 0 {
		if code := strings.TrimSpace(q[i+1:]); len(code) == 2 {
			q, cc = strings.TrimSpace(q[:i]), strings.ToUpper(code)
		}
	}
	if q == "" {
		return Place{}, fmt.Errorf("%w: empty name", ErrCityNotFound)
	}
	var best *cityRow
	bestRank := 0 // 2 = exact, 1 = word prefix
	for i := range cities {
		c := &cities[i]
		if cc != "" && c.Country != cc {
			continue
		}
		rank := 0
		switch {
		case c.name == q || c.ascii == q:
			rank = 2
		case strings.HasPrefix(c.name, q+" ") || (c.ascii != "" && strings.HasPrefix(c.ascii, q+" ")):
			rank = 1
		}
		if rank == 0 {
			continue
		}
		if rank > bestRank || (rank == bestRank && c.Population > best.Population) {
			best, bestRank = c, rank
		}
	}
	if best == nil {
		return Place{}, fmt.Errorf("%w: %q (try \"City, CC\" or coordinates \"lat,lon\")", ErrCityNotFound, query)
	}
	return best.Place, nil
}
