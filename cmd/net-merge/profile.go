package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"net-merge/internal/nics"
	"net-merge/internal/state"
	"net-merge/internal/xray"
)

const profileUsage = `net-merge profile: tunnel each adapter through its own Xray instance (VLESS).

  net-merge profile add [-name N] <vless://link>   import a share link
  net-merge profile list                            profiles, mode and assignments
  net-merge profile pin <id> [-adapter A] [-ca] [-yes]
                                                    review and pin the server's certificate
                                                    (needed for links that ask to skip verification)
  net-merge profile assign <adapter> <id> [-instances N]   tunnel an adapter through a profile
  net-merge profile unassign <adapter>
  net-merge profile default <id|none>               profile for adapters with no assignment
  net-merge profile mode direct|tunnel|mixed        direct: as always. tunnel: every adapter through
                                                    its tunnel, nothing leaves directly. mixed: only
                                                    adapters with a profile
  net-merge profile rm <id>

Changes take effect in a running net-merge within a few seconds. Flag: -state-dir.
`

func cmdProfile(args []string) {
	dir := state.DefaultDir()
	// -state-dir may come first, as for the other commands.
	if len(args) >= 2 && args[0] == "-state-dir" {
		dir, args = args[1], args[2:]
	}
	if err := runProfile(args, dir, os.Stdout, os.Stdin); err != nil {
		if errors.Is(err, errUsage) {
			fmt.Fprint(os.Stderr, profileUsage)
			os.Exit(2)
		}
		die(err)
	}
}

var errUsage = errors.New("usage")

func runProfile(args []string, dir string, out io.Writer, in io.Reader) error {
	if len(args) == 0 {
		return errUsage
	}
	cmd, args := args[0], args[1:]
	p, err := state.LoadProfiles(dir)
	if err != nil {
		return err
	}
	save := func() error {
		if err := state.Prepare(dir); err != nil {
			return err
		}
		return state.SaveProfiles(dir, p)
	}
	fs := flag.NewFlagSet("profile "+cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	// Flags may come before or after the positional arguments.
	parse := func(want int) ([]string, error) {
		var pos []string
		for len(args) > 0 {
			if err := fs.Parse(args); err != nil {
				return nil, fmt.Errorf("profile %s: %v", cmd, err)
			}
			args = fs.Args()
			if len(args) > 0 {
				pos, args = append(pos, args[0]), args[1:]
			}
		}
		if len(pos) != want {
			return nil, errUsage
		}
		return pos, nil
	}

	switch cmd {
	case "add":
		name := fs.String("name", "", "display name")
		pos, err := parse(1)
		if err != nil {
			return err
		}
		pr, err := xray.ParseLink(pos[0])
		if err != nil {
			return err
		}
		if *name != "" {
			pr.Name = *name
		}
		id, err := p.Add(pr)
		if err != nil {
			return err
		}
		if err := save(); err != nil {
			return err
		}
		fmt.Fprintf(out, "added %s (id %s)\n", pr, id)
		if pr.NeedsPin {
			fmt.Fprintf(out, "\nThis link asks to skip certificate verification (allowInsecure). Xray no longer allows that,\n"+
				"so the profile cannot start until you pin the server's certificate:\n\n  net-merge profile pin %s\n", id)
		}
		if p.Mode == "" {
			fmt.Fprintf(out, "\nNothing is tunnelled yet. Next: net-merge profile default %s ; net-merge profile mode tunnel\n", id)
		}
		return nil

	case "list":
		if _, err := parse(0); err != nil {
			return err
		}
		fmt.Fprintf(out, "mode: %s\n", orDash(p.Mode, state.ModeDirect))
		if len(p.Profiles) == 0 {
			fmt.Fprintln(out, "no profiles (net-merge profile add <link>)")
			return nil
		}
		for _, pr := range p.Profiles {
			trust := "CA-verified"
			switch {
			case pr.Security != "tls":
				trust = pr.Security
			case len(pr.PinnedPeerCertSHA256) > 0:
				trust = fmt.Sprintf("pinned (%s…)", pr.PinnedPeerCertSHA256[0][:12])
			case pr.NeedsPin:
				trust = "NEEDS PIN"
			}
			def := ""
			if pr.ID == p.DefaultProfile {
				def = "  [default]"
			}
			fmt.Fprintf(out, "  %-9s %-40s %s:%d  sni %s  %s%s\n", pr.ID, trunc(pr.Name, 40), pr.Server, pr.Port, orDash(pr.SNI, "-"), trust, def)
		}
		names := make([]string, 0, len(p.Assignments))
		for n := range p.Assignments {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			a := p.Assignments[n]
			fmt.Fprintf(out, "  adapter %-14s -> %s x%d\n", n, a.Profile, max(a.Instances, 1))
		}
		return nil

	case "rm":
		pos, err := parse(1)
		if err != nil {
			return err
		}
		if !p.Remove(pos[0]) {
			return fmt.Errorf("no profile with id %s", pos[0])
		}
		fmt.Fprintf(out, "removed %s\n", pos[0])
		return save()

	case "assign":
		n := fs.Int("instances", 1, "Xray instances for this adapter")
		pos, err := parse(2)
		if err != nil {
			return err
		}
		if *n < 1 {
			return errors.New("-instances must be at least 1")
		}
		if err := p.Assign(pos[0], pos[1], *n); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s -> %s x%d\n", pos[0], pos[1], *n)
		return save()

	case "unassign":
		pos, err := parse(1)
		if err != nil {
			return err
		}
		if _, ok := p.Assignments[pos[0]]; !ok {
			return fmt.Errorf("%s has no assignment", pos[0])
		}
		delete(p.Assignments, pos[0])
		return save()

	case "default":
		pos, err := parse(1)
		if err != nil {
			return err
		}
		if pos[0] == "none" {
			p.DefaultProfile = ""
		} else if _, ok := p.Get(pos[0]); !ok {
			return fmt.Errorf("no profile with id %s", pos[0])
		} else {
			p.DefaultProfile = pos[0]
		}
		return save()

	case "mode":
		pos, err := parse(1)
		if err != nil {
			return err
		}
		switch pos[0] {
		case state.ModeDirect, state.ModeTunnel, state.ModeMixed:
		default:
			return fmt.Errorf("mode must be direct, tunnel or mixed, got %q", pos[0])
		}
		p.Mode = pos[0]
		if p.Mode != state.ModeDirect && p.DefaultProfile == "" && len(p.Assignments) == 0 {
			fmt.Fprintln(out, "note: no default profile and no assignments yet, so nothing will be tunnelled")
		}
		fmt.Fprintf(out, "mode: %s\n", p.Mode)
		return save()

	case "pin":
		adapter := fs.String("adapter", "", "fetch the certificate through this adapter")
		ca := fs.Bool("ca", false, "pin the issuing (intermediate) certificate instead of the server's own")
		yes := fs.Bool("yes", false, "do not ask for confirmation")
		pos, err := parse(1)
		if err != nil {
			return err
		}
		pr, ok := p.Get(pos[0])
		if !ok {
			return fmt.Errorf("no profile with id %s", pos[0])
		}
		if pr.Security != "tls" {
			return fmt.Errorf("profile %s uses %s, not tls: there is no certificate to pin", pr.ID, pr.Security)
		}
		if err := pinProfile(&pr, *adapter, *ca, *yes, out, in); err != nil {
			return err
		}
		if err := p.Update(pr); err != nil {
			return err
		}
		return save()
	}
	return errUsage
}

// pinProfile shows the certificates the server presents and, once confirmed, pins one.
func pinProfile(pr *xray.Profile, adapter string, ca, yes bool, out io.Writer, in io.Reader) error {
	dial, err := adapterDialer(adapter)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(pr.Server, strconv.Itoa(pr.Port))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	certs, err := xray.FetchCertificates(ctx, dial, addr, pr.SNI, pr.ALPN)
	if err != nil {
		return fmt.Errorf("could not read the certificate from %s: %w", addr, err)
	}
	fmt.Fprintf(out, "%s presented %d certificate(s) for server name %q:\n\n", addr, len(certs), pr.SNI)
	for i, c := range certs {
		role := "server certificate"
		if i > 0 {
			role = "issuer certificate"
		}
		fmt.Fprintf(out, "  [%d] %s\n      subject  %s\n      issuer   %s\n      expires  %s\n      sha256   %s\n",
			i, role, c.Subject, c.Issuer, c.NotAfter.Format("2006-01-02"), c.SHA256)
	}
	pick := 0
	if ca {
		if len(certs) < 2 || !certs[1].IsCA {
			return errors.New("the server did not present an issuer certificate to pin: pin the server's own (leave out -ca)")
		}
		pick = 1
	}
	fmt.Fprintf(out, "\nPinning [%d] means Xray will only talk to a server that presents exactly that certificate.\n", pick)
	if pick == 0 {
		fmt.Fprintln(out, "It stops working when the server's certificate is renewed; run this command again then.\n"+
			"Compare the fingerprint with the one your server's operator gives you before accepting.")
	}
	if !yes {
		fmt.Fprintf(out, "\nPin it? [y/N] ")
		line, _ := bufio.NewReader(in).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			return errors.New("not pinned")
		}
	}
	pr.PinnedPeerCertSHA256 = []string{certs[pick].SHA256}
	pr.NeedsPin = false
	fmt.Fprintf(out, "pinned %s…\n", certs[pick].SHA256[:16])
	return nil
}

// adapterDialer returns a dialer that goes out through the named adapter, or nil for the default.
func adapterDialer(name string) (xray.DialFunc, error) {
	if name == "" {
		return nil, nil
	}
	found, _, err := nics.DiscoverNicsDetailed(nil, nil)
	if err != nil {
		return nil, err
	}
	for _, n := range found {
		if n.Name == name {
			return func(ctx context.Context, network, addr string) (net.Conn, error) {
				d := net.Dialer{LocalAddr: &net.TCPAddr{IP: n.IP}, Control: nics.ForceEgress(n.Index, false), Timeout: 10 * time.Second}
				return d.DialContext(ctx, "tcp4", addr)
			}, nil
		}
	}
	return nil, fmt.Errorf("no adapter called %q (see: net-merge list)", name)
}

func orDash(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
