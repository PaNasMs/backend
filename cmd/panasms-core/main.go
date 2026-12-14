package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"panasms.local/backend/internal/api"
	"panasms.local/backend/internal/auth"
	"panasms.local/backend/internal/store"
	"sync"
	"syscall"
	"time"
)

func main() {
	addr := flag.String("listen", "127.0.0.1:8080", "listen address")
	db := flag.String("db", "/var/lib/panasms/state.db", "SQLite file")
	static := flag.String("static", "/usr/share/panasms/ui", "SPA assets")
	socket := flag.String("agent", "/run/panasms-agent/agent.sock", "agent socket")
	cert := flag.String("cert", "", "TLS certificate")
	key := flag.String("key", "", "TLS key")
	allowHTTP := flag.Bool("allow-http", false, "allow unencrypted HTTP outside loopback")
	flag.Parse()
	secure := *cert != "" && *key != ""
	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		log.Fatal(err)
	}
	if !secure && !*allowHTTP && (net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback()) {
		log.Fatal("TLS required outside loopback")
	}
	allowed, policyErr := auth.AccessPolicy(os.Getenv("PANASMS_AUTH_MODE"), os.Getenv("PANASMS_ALLOWED_USERS"))
	if policyErr != nil {
		log.Fatal(policyErr)
	}

	data, err := store.Open(*db)
	if err != nil {
		log.Fatal(err)
	}
	defer data.Close()
	s := api.New(data, *socket, *static, allowed, secure)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go s.Run(ctx)
	go s.ServeHome(ctx)
	go s.ServeHomeMQTT(ctx)
	go func() {
		if err := s.ServeGrantBroker(ctx, "/run/panasms-core/grants.sock"); err != nil {
			log.Fatal(err)
		}
	}()
	srv := &http.Server{Addr: *addr, Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 0, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(c)
	}()
	log.Printf("PaNasMs core listening on %s (TLS=%t)", *addr, secure)
	if secure {
		pair, loadErr := tls.LoadX509KeyPair(*cert, *key)
		if loadErr != nil {
			log.Fatal(loadErr)
		}
		var lock sync.Mutex
		var loaded os.FileInfo
		current := &pair
		srv.TLSConfig = &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			lock.Lock()
			defer lock.Unlock()
			if info, e := os.Stat(*cert); e == nil && (loaded == nil || !os.SameFile(info, loaded)) {
				if next, e := tls.LoadX509KeyPair(*cert, *key); e == nil {
					current = &next
					loaded = info
				}
			}
			return current, nil
		}}
		err = srv.ListenAndServeTLS("", "")
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
