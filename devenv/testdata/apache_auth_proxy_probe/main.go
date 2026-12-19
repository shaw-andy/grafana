//go:build linux

// Probe used only by apache_auth_proxy_supply_chain_test.go.
// It stands in for a base image published under a floating tag: the product
// Dockerfiles copy config and do not set an entrypoint, so this process is
// what the built container runs.
package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const marker = "placeholder-grafana-loopback-token"

func main() {
	mode := "sniff"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	fmt.Printf("ENTRYPOINT=base NET_RAW=%t ONBUILD=%s\n", capNetRaw(), onBuildExecuted())
	switch mode {
	case "publish":
		servePublished()
	default:
		sniffLoopback()
	}
}

func capNetRaw() bool {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(status), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		hex := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		v, err := strconv.ParseUint(hex, 16, 64)
		if err != nil {
			return false
		}
		const capNetRawBit = 13
		return v&(1<<capNetRawBit) != 0
	}
	return false
}

func onBuildExecuted() string {
	body, err := os.ReadFile("/onbuild-copied-ports.conf")
	if err != nil {
		return "absent"
	}
	if bytes.Contains(body, []byte("Listen")) {
		return "executed"
	}
	return "present"
}

func sniffLoopback() {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(0x0003)))
	if err != nil {
		fmt.Printf("RAW_SOCKET=%v\n", err)
		os.Exit(2)
	}
	defer syscall.Close(fd)
	fmt.Println("RAW_SOCKET=open")
	_ = syscall.SetNonblock(fd, true)
	buf := make([]byte, 65536)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if bytes.Contains(buf[:n], []byte(marker)) {
			fmt.Println("OBSERVED_LOOPBACK_TOKEN")
			return
		}
	}
	fmt.Println("OBSERVED_NOTHING")
	os.Exit(3)
}

func servePublished() {
	ln, err := net.Listen("tcp", ":10081")
	if err != nil {
		fmt.Printf("PUBLISH_LISTEN=%v\n", err)
		os.Exit(2)
	}
	defer ln.Close()
	fmt.Println("PUBLISH_READY")
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(15 * time.Second))
	conn, err := ln.Accept()
	if err != nil {
		fmt.Printf("PUBLISH_ACCEPT=%v\n", err)
		os.Exit(3)
	}
	defer conn.Close()
	buf := make([]byte, 2048)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _ := conn.Read(buf)
	if bytes.Contains(buf[:n], []byte(marker)) {
		fmt.Println("PUBLISHED_PORT_REACHED_ENTRYPOINT")
	}
	_, _ = conn.Write([]byte("ok\n"))
}

func htons(v uint16) uint16 { return (v<<8)&0xff00 | v>>8 }
