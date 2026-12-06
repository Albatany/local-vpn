package main

import (
	"errors"
	"math"
	"strings"
	"testing"
)

func TestHaversine(t *testing.T) {
	near := func(got, want, tol float64) bool { return math.Abs(got-want) <= tol }
	if d := Haversine(Point{51.5074, -0.1278}, Point{48.8566, 2.3522}); !near(d, 343.6, 0.5) {
		t.Errorf("London-Paris %.1f", d)
	}
	if d := Haversine(Point{-1.6101, 103.6131}, Point{1.293056, 103.855833}); !near(d, 324, 1) {
		t.Errorf("Jambi-Singapore %.1f", d)
	}
	if d := Haversine(Point{0, 0}, Point{0, 180}); !near(d, math.Pi*EarthRadiusKM, 0.01) {
		t.Errorf("antipode %.2f", d)
	}
	if d := Haversine(Point{10, 10}, Point{10, 10}); d != 0 {
		t.Errorf("same point %v", d)
	}
}

func TestParseCoords(t *testing.T) {
	p, ok, err := ParseCoords("-1.61, 103.61")
	if !ok || err != nil || p != (Point{-1.61, 103.61}) {
		t.Fatalf("got %v %v %v", p, ok, err)
	}
	if _, ok, _ := ParseCoords("Jambi"); ok {
		t.Error("city treated as coords")
	}
	for _, bad := range []string{"91,0", "0,181", "-91,0", "NaN,0"} {
		if _, ok, err := ParseCoords(bad); !ok || err == nil {
			t.Errorf("%q: want shaped+error", bad)
		}
	}
}

func TestParseRadius(t *testing.T) {
	good := map[string]float64{"500": 500, "500km": 500, "500 km": 500, "12.5": 12.5, "20038": 20038, "1000": 1000}
	for in, want := range good {
		if got, err := ParseRadius(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"0", "-5", "20039", "abc", "", "NaN", "Inf", "1.000", "2.500", "1,000"} {
		if _, err := ParseRadius(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := ParseRadius("1.000"); err == nil || !strings.Contains(err.Error(), "1000") {
		t.Errorf("no hint: %v", err)
	}
}

func TestLookupCity(t *testing.T) {
	p, err := LookupCity("Jambi")
	if err != nil || p.Country != "ID" || math.Abs(p.Point.Lat+1.6) > 0.1 || math.Abs(p.Point.Lon-103.6) > 0.1 {
		t.Fatalf("Jambi: %+v %v", p, err)
	}
	if p, _ := LookupCity("london"); p.Country != "GB" {
		t.Errorf("london -> %s", p.Country)
	}
	if p, _ := LookupCity("London, CA"); p.Country != "CA" {
		t.Errorf("London, CA -> %s", p.Country)
	}
	if _, err := LookupCity("Xqzzyville"); !errors.Is(err, ErrCityNotFound) {
		t.Errorf("want ErrCityNotFound, got %v", err)
	}
}
