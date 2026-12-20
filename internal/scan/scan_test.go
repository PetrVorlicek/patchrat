package scan

import (
	"strings"
	"testing"
)

func TestCompareDeb(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0-1", "1.0-2", -1},
		{"1.0~rc1-1", "1.0-1", -1},
		{"1.0", "1.0~", 1},
		{"1:1.0", "2.0", 1},
		{"3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.5", -1},
		{"3.0.13-0ubuntu3.10", "3.0.13-0ubuntu3.9", 1},
		{"2.5.0-1+deb12u6", "2.5.0-1+deb12u5", 1},
		{"2.5.0-1+deb12u6", "2.5.0-1+deb12u6", 0},
		{"1.0a", "1.0+", -1}, // letters before other characters
		{"1.0", "1.0a", -1},  // the end before letters
		{"6.8.0-45.45", "6.8.0-100.100", -1},
		{"156.0.8078.159-1~deb13u1", "156.0.8078.159-1", -1},
		{"7.35.0-1ubuntu2.20+esm26", "7.35.0-1ubuntu2.20", 1},
	} {
		if got := CompareDeb(c.a, c.b); got != c.want {
			t.Errorf("CompareDeb(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareDeb(c.b, c.a); got != -c.want {
			t.Errorf("CompareDeb(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestCompareRPM(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0-1", "1.0-1", 0},
		{"1.0-1", "1.0-2", -1},
		{"2.0.12-160100.1.1", "2.0.12-160100.1.2", -1},
		{"1.10-1", "1.9-1", 1},
		{"1.0a-1", "1.0-1", 1},
		{"1.0~rc1-1", "1.0-1", -1},
		{"1.0^git1-1", "1.0-1", 1},
		{"1.0^git1-1", "1.0.1-1", -1},
		{"1:1.0-1", "2.0-1", 1},
		{"1.0.a-1", "1.0.1-1", -1}, // numbers are newer than letters
		{"3.1.4-150600.5.15.1", "3.1.4-150600.5.9.1", 1},
		{"1.0", "1.0-5", 0},
	} {
		if got := CompareRPM(c.a, c.b); got != c.want {
			t.Errorf("CompareRPM(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareRPM(c.b, c.a); got != -c.want {
			t.Errorf("CompareRPM(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestReadDpkgStatus(t *testing.T) {
	status := `Package: libssl3t64
Status: install ok installed
Source: openssl (3.0.13-0ubuntu3.4)
Version: 3.0.13-0ubuntu3.4
Description: Secure Sockets Layer toolkit
 continuation line: Status: deinstall ok config-files

Package: openssl
Status: install ok installed
Version: 3.0.13-0ubuntu3.5

Package: nginx-core
Status: deinstall ok config-files
Source: nginx
Version: 1.24.0-2ubuntu7

Package: curl
Status: hold ok installed
Version: 8.5.0-2ubuntu10.6

Package: linux-modules-6.8.0-45-generic
Status: install ok installed
Source: linux
Version: 6.8.0-45.45

Package: linux-modules-6.8.0-50-generic
Status: install ok installed
Source: linux
Version: 6.8.0-50.51`
	got, err := ReadDpkgStatus(strings.NewReader(status))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"openssl": "3.0.13-0ubuntu3.4", "curl": "8.5.0-2ubuntu10.6", "linux": "6.8.0-45.45"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for n, v := range want {
		if got[n] != v {
			t.Errorf("%s = %q, want %q", n, got[n], v)
		}
	}
}

func TestReadRPMList(t *testing.T) {
	list := `libopenssl3 3.1.4-150600.5.15.1 openssl-3-3.1.4-150600.5.15.1.src.rpm
apache2-utils 2.4.58-150600.5.3.1 apache2-2.4.58-150600.5.3.1.src.rpm
gpg-pubkey 39db7c82-5f68629b (none)

curl 8.6.0-150600.4.9.1
`
	got, err := ReadRPMList(strings.NewReader(list))
	if err != nil {
		t.Fatal(err)
	}
	for n, v := range map[string]string{
		"libopenssl3": "3.1.4-150600.5.15.1", "openssl-3": "3.1.4-150600.5.15.1",
		"apache2-utils": "2.4.58-150600.5.3.1", "apache2": "2.4.58-150600.5.3.1", "curl": "8.6.0-150600.4.9.1",
	} {
		if got[n] != v {
			t.Errorf("%s = %q, want %q", n, got[n], v)
		}
	}
	if _, ok := got["gpg-pubkey"]; ok {
		t.Error("gpg-pubkey should be skipped")
	}
	if _, err := ReadRPMList(strings.NewReader("just-a-name\n")); err == nil || !strings.Contains(err.Error(), "rpm -qa") {
		t.Errorf("bad line: err = %v, want a hint with the rpm command", err)
	}
}

func TestSystem(t *testing.T) {
	for _, c := range []struct {
		id, ver, want string
	}{
		{"ubuntu", "24.04", "ubuntu:24.04"},
		{"debian", "12", "debian:12"},
		{"sles", "15.6", "sles:15-sp6"},
		{"sles", "15", "sles:15"},
		{"sles", "16.0", "sles:16.0"},
		{"opensuse-leap", "15.6", "opensuse-leap:15.6"},
		{"alpine", "3.20.3", "alpine:3.20.3"},
	} {
		got, err := System(map[string]string{"ID": c.id, "VERSION_ID": c.ver})
		if err != nil || got != c.want {
			t.Errorf("System(%s %s) = %q, %v; want %q", c.id, c.ver, got, err, c.want)
		}
	}
	if _, err := System(map[string]string{"ID": "debian"}); err == nil {
		t.Error("missing VERSION_ID should be an error")
	}
}
