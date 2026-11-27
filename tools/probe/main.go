// Command probe sends or receives a single synthetic marker over literal loopback.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"time"
)

var markerPattern = regexp.MustCompile(`^[A-Z0-9_-]{1,64}$`)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(out, "Usage: probe receive|send --addr LOOPBACK:PORT --marker MARKER [--timeout DURATION]")
		return 0
	}
	if len(args) == 0 || (args[0] != "receive" && args[0] != "send") {
		fmt.Fprintln(stderr, "probe: specify receive or send")
		return 2
	}
	mode := args[0]
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(stderr)
	address := flags.String("addr", "", "literal loopback address and port")
	marker := flags.String("marker", "", "expected synthetic marker")
	timeout := flags.Duration("timeout", 3*time.Second, "deadline, up to one minute")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	parsed, err := netip.ParseAddrPort(*address)
	if err != nil || !parsed.Addr().IsLoopback() || parsed.Addr().Zone() != "" ||
		(mode == "send" && parsed.Port() == 0) || !markerPattern.MatchString(*marker) ||
		*timeout <= 0 || *timeout > time.Minute || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "probe: supply a literal loopback address, a valid marker, and a positive timeout up to one minute")
		return 2
	}
	deadline := time.Now().Add(*timeout)
	if mode == "receive" {
		err = receive(parsed, *marker, deadline, out)
	} else {
		err = send(parsed, *marker, deadline, out)
	}
	if err != nil {
		fmt.Fprintln(stderr, "probe:", err)
		return 1
	}
	return 0
}

func receive(address netip.AddrPort, marker string, deadline time.Time, out io.Writer) error {
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(address))
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := listener.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(out, "READY", listener.Addr()); err != nil {
		return err
	}
	conn, err := listener.AcceptTCP()
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if err := expect(conn, marker); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(conn, "RECEIPT", marker); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "RECEIVED", marker)
	return err
}

func send(address netip.AddrPort, marker string, deadline time.Time, out io.Writer) error {
	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial("tcp", address.String())
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(conn, marker); err != nil {
		return err
	}
	if err := expect(conn, "RECEIPT "+marker); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "RECEIPT", marker)
	return err
}

func expect(conn net.Conn, expected string) error {
	reader := bufio.NewReaderSize(conn, len(expected)+1)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return fmt.Errorf("read marker or receipt: %w", err)
	}
	if string(line) != expected+"\n" {
		return errors.New("unexpected marker or receipt")
	}
	return nil
}
