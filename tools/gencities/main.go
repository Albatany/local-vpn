// Command gencities rebuilds data/cities.tsv.gz from a GeoNames
// cities15000.txt dump (https://download.geonames.org/export/dump/).
//
// Usage: go run ./tools/gencities <cities15000.txt> data/cities.tsv.gz
package main

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"os"
	"strings"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: gencities <cities15000.txt> <out.tsv.gz>")
		os.Exit(2)
	}
	if err := convert(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "gencities:", err)
		os.Exit(1)
	}
}

func convert(inPath, outPath string) error {
	in, err := os.Open(inPath)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer out.Close()
	gz, err := gzip.NewWriterLevel(out, gzip.BestCompression)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(gz)
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 1<<20) // alternate-names column can be long
	rows := 0
	for sc.Scan() {
		c := strings.Split(sc.Text(), "\t")
		if len(c) < 15 {
			return fmt.Errorf("line %d: %d columns, want >= 15", rows+1, len(c))
		}
		name, ascii := c[1], c[2]
		if ascii == name {
			ascii = ""
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", name, ascii, c[8], c[4], c[5], c[14])
		rows++
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	fmt.Printf("wrote %d cities to %s\n", rows, outPath)
	return nil
}
