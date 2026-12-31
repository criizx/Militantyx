// Command dashboard is a read-only local server: a JSON API over ML result
// directories and C++ extract directories, plus the built React SPA.
//
// The server never modifies data. It binds to 127.0.0.1 by default and, when
// bound to a loopback address, rejects requests whose Host header is not a
// loopback name (protects against DNS rebinding from a browser tab).
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
)

func main() {
	results := flag.String("results", "", "Directory of run result subdirs (metrics.json)")
	extracts := flag.String("extracts", "", "Directory of militantyx extract output subdirs")
	static := flag.String("static", "", "Built SPA directory, used as is. Default: first of ../dist, sources/dashboard/dist, dist (relative to the working directory) that contains index.html")
	host := flag.String("host", "127.0.0.1", "Address to bind")
	port := flag.Int("port", 8765, "TCP port")
	quiet := flag.Bool("quiet", false, "Do not log requests")
	flag.Parse()
	if *results == "" && *extracts == "" {
		fmt.Fprintln(os.Stderr, "error: pass at least one of --results or --extracts")
		flag.Usage()
		os.Exit(2)
	}
	if !loopbackHosts[*host] {
		fmt.Fprintln(os.Stderr, "WARNING: binding to a non-loopback address exposes research data "+
			"to the network; the server has no authentication.")
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(*host, strconv.Itoa(*port)))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	staticDir := *static
	if staticDir == "" {
		staticDir = defaultStaticDir()
	}
	srv := NewServer(NewDashboardData(*results, *extracts), staticDir, loopbackHosts[*host], *quiet)
	addr := ln.Addr().(*net.TCPAddr)
	fmt.Printf("militantyx dashboard: http://%s/\n", net.JoinHostPort(addr.IP.String(), strconv.Itoa(addr.Port)))
	if err := http.Serve(ln, srv); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
