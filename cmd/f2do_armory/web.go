//go:build tamago || armorytest

package main

import (
	"net/http"

	"github.com/geesawra/f2do/internal/demo"
)

const (
	armoryHostname = "f2do.local"
	armoryOrigin   = "https://" + armoryHostname
)

func mountDemo(mux *http.ServeMux, options demo.Options) error {
	handler, err := demo.NewWithOptions(armoryHostname, armoryOrigin, options)
	if err != nil {
		return err
	}
	mux.Handle("/", handler)
	mux.HandleFunc("GET /logs/{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/logs", http.StatusMovedPermanently)
	})
	return nil
}

func redirectToHTTPS(w http.ResponseWriter, r *http.Request) {
	target := armoryOrigin + r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusMovedPermanently)
}
