package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"eventsmanager/bus"
)

func main() {
	port := flag.Int("port", 4000, "listen port")
	flag.Parse()
	var o bus.ServerOptions
	if h, ok := os.LookupEnv("BUS_PSK"); ok {
		k, err := bus.ParsePSK(h)
		if err != nil {
			log.Fatal("BUS_PSK: ", err)
		}
		o.PSK = k
	}
	peers, advertise := os.Getenv("BUS_PEERS"), os.Getenv("BUS_ADVERTISE")
	if peers != "" || advertise != "" {
		o.Cluster = &bus.ClusterOptions{Advertise: advertise}
		for _, a := range strings.Split(peers, ",") {
			if a = strings.TrimSpace(a); a != "" {
				o.Cluster.Peers = append(o.Cluster.Peers, a)
			}
		}
		if v, ok := os.LookupEnv("BUS_CAPACITY"); ok {
			c, err := strconv.ParseFloat(v, 64)
			if err != nil || c <= 0 {
				log.Fatal("BUS_CAPACITY must be a positive number")
			}
			o.Cluster.Capacity = c
		}
		if v, ok := os.LookupEnv("BUS_INTERVAL"); ok {
			ms, err := strconv.Atoi(v)
			if err != nil || ms <= 0 {
				log.Fatal("BUS_INTERVAL must be a positive number of milliseconds")
			}
			o.Cluster.Interval = time.Duration(ms) * time.Millisecond
		}
		o.Cluster.NoRebalance = os.Getenv("BUS_REBALANCE") == "0"
		if h, ok := os.LookupEnv("BUS_CLUSTER_PSK"); ok {
			k, err := bus.ParsePSK(h)
			if err != nil {
				log.Fatal("BUS_CLUSTER_PSK: ", err)
			}
			o.Cluster.PSK = k
		}
	}
	if _, err := bus.Listen(":"+strconv.Itoa(*port), o); err != nil {
		log.Fatal(err)
	}
	fmt.Println("listening", *port)
	select {}
}
