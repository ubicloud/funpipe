// Command funpipe serves funpipe on its standard input and output, most
// often as sshd's forced command:
//
//	funpipe [-allow FILE] [-log FILE] [HOST PORT | PATH]
//	funpipe -pass SOCKET [HOST PORT | PATH]
//	funpipe -listen SOCKET [-uid UID | -any-uid] [-mode MODE] [-allow FILE] [-log FILE]
//
// With no destination it serves the stream multiplexer that mews and the
// other clients speak. With one, in its arguments or in
// SSH_ORIGINAL_COMMAND (as "ssh -T bastion HOST PORT" sends it from a
// ProxyCommand), it serves that one stream, each way closing on its own
// as nc -N does. An empty SSH_ORIGINAL_COMMAND, or "funpipe", is the
// multiplexer.
//
// It logs a line as each stream opens and as it ends: to syslog, or to
// FILE with -log. With -allow it admits only the destinations FILE lists,
// read afresh for each stream: a line is "NET PORT", NET an address or a
// prefix, or a Unix socket's absolute path, and # starts a comment. A
// destination named by a host name is on no list, and a list with a line
// it cannot read admits nothing. Without -allow it admits every TCP
// destination and no Unix socket.
//
// With -pass it serves nothing itself. It passes its standard input and
// output, and what the session asks for, over the Unix socket SOCKET to a
// funpipe listening there with -listen, which serves the session as its
// own; -pass exits with its answer (handoff.go). The list and the log are
// the listener's, so -pass refuses -allow and -log rather than ignore
// them, and -listen refuses a destination. The listener's socket is 0600,
// or MODE with -mode, and it serves only sessions passed by its own uid,
// or by UID with -uid (SO_PEERCRED: Linux only, so elsewhere -listen
// refuses every session). Only -any-uid turns the check off.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log/syslog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ubicloud/funpipe/go/server"
)

func main() {
	// When the client goes, sshd closes our stdin and stdout, and the
	// streams still open each send it a last frame. Go's default for a
	// write to a closed stdout is to die of SIGPIPE, before the streams'
	// ends are logged; ignored, the write fails and the streams end.
	signal.Ignore(syscall.SIGPIPE)
	allow := flag.String("allow", "", "admit only the destinations this file lists")
	logTo := flag.String("log", "", "log to this file, not to syslog")
	pass := flag.String("pass", "", "hand the session to the funpipe listening on this Unix socket")
	listen := flag.String("listen", "", "serve the sessions handed to this Unix socket")
	uid := flag.Int("uid", -1, "with -listen: serve only sessions passed by this uid, not by funpipe's own")
	modeArg := flag.String("mode", "0600", "with -listen: the socket's mode, in octal")
	anyUID := flag.Bool("any-uid", false, "with -listen: serve sessions passed by any uid")
	flag.Parse()
	if err := checkFlags(*pass, *listen, *allow, *logTo, flag.NArg()); err != nil {
		fmt.Fprintln(os.Stderr, "funpipe:", err)
		os.Exit(2)
	}
	set := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })
	mode, err := listenFlags(*listen, set, *uid, *modeArg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "funpipe:", err)
		os.Exit(2)
	}
	switch {
	case *anyUID:
		*uid = -1
	case !set["uid"]:
		*uid = os.Geteuid()
	}

	dest := strings.Join(flag.Args(), " ")
	if dest == "" {
		dest = strings.TrimSpace(os.Getenv("SSH_ORIGINAL_COMMAND"))
	}
	if *pass != "" {
		os.Exit(passOn(*pass, dest, os.Stdin, os.Stdout))
	}
	lg, err := newLogger(*logTo)
	if err != nil {
		fmt.Fprintln(os.Stderr, "funpipe:", err)
		os.Exit(1)
	}
	s := &server.Server{Hook: hook(lg, *allow), Unix: *allow != ""}
	if *listen != "" {
		err = listenOn(*listen, s, lg, *uid, mode)
	} else {
		who := "a local user"
		if c := strings.Fields(os.Getenv("SSH_CONNECTION")); len(c) >= 2 {
			who = c[0] + " port " + c[1]
		}
		err = serve(s, lg, fmt.Sprintf("session from %s, uid %d", who, os.Getuid()), os.Stdin, os.Stdout, dest)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "funpipe:", err)
		os.Exit(1)
	}
}

// checkFlags refuses flags that would be ignored: a list that silently
// does not apply is worse than none.
func checkFlags(pass, listen, allow, logTo string, nargs int) error {
	switch {
	case pass != "" && listen != "":
		return errors.New("-pass and -listen are the two ends of a handoff: give one")
	case pass != "" && (allow != "" || logTo != ""):
		return errors.New("-pass serves nothing itself: give -allow and -log to the funpipe -listen it passes to")
	case listen != "" && nargs > 0:
		return errors.New("-listen takes no destination: each session passed to it names its own")
	}
	return nil
}

// listenFlags tests -uid, -any-uid and -mode for compatibility, and
// parses the mode.
func listenFlags(listen string, set map[string]bool, uid int, mode string) (os.FileMode, error) {
	switch {
	case listen == "" && (set["uid"] || set["any-uid"] || set["mode"]):
		return 0, errors.New("-uid, -any-uid and -mode are for -listen")
	case set["uid"] && set["any-uid"]:
		return 0, errors.New("-uid names one uid and -any-uid admits all: give one")
	case set["uid"] && uid < 0:
		return 0, fmt.Errorf("-uid %d: not a uid", uid)
	}
	m, err := strconv.ParseUint(mode, 8, 32)
	if err != nil || m > 0o777 {
		return 0, fmt.Errorf("-mode %s: not a mode in octal, such as 0660", mode)
	}
	return os.FileMode(m), nil
}

// serve serves one session on in and out: the multiplexer, or one stream
// to dest.
func serve(s *server.Server, lg *logger, who string, in, out *os.File, dest string) error {
	var err error
	if dest == "" || dest == "funpipe" {
		lg.printf("%s: the multiplexer", who)
		err = s.Serve(in, out)
	} else {
		lg.printf("%s: one stream to %q", who, dest)
		err = s.Splice(in, stdout{out}, dest)
	}
	if err != nil {
		lg.printf("%s ended: %v", who, err)
	}
	return err
}

// hook admits a stream by the list, if there is one, and logs it.
func hook(lg *logger, list string) server.Hook {
	return func(e server.Event) error {
		where := e.Network + " " + e.Address
		if e.Network == "" {
			where = strconv.Quote(e.Address)
		}
		if e.End {
			if e.Err != nil {
				lg.printf("stream %d %s ended: %v", e.Stream, where, e.Err)
			} else {
				lg.printf("stream %d %s ended, up %d down %d in %s", e.Stream, where, e.Up, e.Down,
					time.Since(e.Opened).Round(time.Millisecond))
			}
			return nil
		}
		if list != "" {
			if err := allowed(list, e.Network, e.Address); err != nil {
				return err
			}
		}
		lg.printf("stream %d %s open", e.Stream, where)
		return nil
	}
}

type entry struct {
	net  netip.Prefix
	port uint64
	path string
}

// allowed reads the list afresh, so an edit applies to the next stream.
func allowed(list, network, address string) error {
	b, err := os.ReadFile(list)
	if err != nil {
		return err
	}
	var entries []entry
	for i, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(strings.SplitN(line, "#", 2)[0])
		switch {
		case len(f) == 0:
			continue
		case len(f) == 1 && strings.HasPrefix(f[0], "/"):
			entries = append(entries, entry{path: filepath.Clean(f[0])})
			continue
		case len(f) == 2:
			n, err := prefix(f[0])
			p, perr := strconv.ParseUint(f[1], 10, 16)
			if err == nil && perr == nil {
				entries = append(entries, entry{net: n, port: p})
				continue
			}
		}
		return fmt.Errorf(`%s:%d: not "NET PORT" or a socket's path`, list, i+1)
	}
	switch network {
	case "unix":
		for _, e := range entries {
			if e.path != "" && e.path == address {
				return nil
			}
		}
	case "tcp":
		host, p, _ := net.SplitHostPort(address)
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("%s: not an address", host)
		}
		ip = ip.Unmap()
		port, _ := strconv.ParseUint(p, 10, 16)
		for _, e := range entries {
			if e.path == "" && e.net.Contains(ip) && e.port == port {
				return nil
			}
		}
	}
	return errors.New("not on the list")
}

func prefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

type logger struct {
	mu   sync.Mutex
	file *os.File
	sys  *syslog.Writer
}

// newLogger logs to the file, else to syslog, else to stderr.
func newLogger(path string) (*logger, error) {
	if path != "" {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		return &logger{file: f}, err
	}
	sys, _ := syslog.New(syslog.LOG_AUTH|syslog.LOG_INFO, "funpipe")
	return &logger{sys: sys}, nil
}

func (l *logger) printf(format string, a ...any) {
	line := fmt.Sprintf(format, a...)
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.file != nil:
		fmt.Fprintf(l.file, "%s %d %s\n", time.Now().UTC().Format(time.RFC3339), os.Getpid(), line)
	case l.sys != nil:
		l.sys.Info(line)
	default:
		fmt.Fprintln(os.Stderr, "funpipe:", line)
	}
}

// stdout closes the session's writing side. sshd may give a command one
// socket for stdin and stdout; closing stdout alone does not end that.
type stdout struct{ *os.File }

func (o stdout) CloseWrite() error {
	if c, err := net.FileConn(o.File); err == nil {
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		c.Close()
	}
	return o.File.Close()
}
