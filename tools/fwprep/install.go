// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/blacktop/go-plist"
)

// The IPSW's members the app downloads (FirmwareDownload.java).
const (
	systemImage  = "141-10327-223.dmg.aea"
	cryptexImage = "141-09773-235.dmg.aea"
	deviceTree   = "DeviceTree.d27ap.im4p"
)

// install makes a root ikernel boots out of the downloaded members, in `root`, which must
// not exist yet or be what an interrupted install left (it is started over).
func install(args []string) error {
	fl := flag.NewFlagSet("install", flag.ExitOnError)
	firmware := fl.String("firmware", "", "directory of the downloaded members")
	root := fl.String("root", "", "the root to make")
	ikernel := fl.String("ikernel", "", "ikernel, which runs the firmware's newfs_apfs for the disk")
	keep := fl.Bool("keep", false, "keep the images afterwards")
	pacMode := fl.String("pac", "auto", "rewrite PAuth instructions (pac.go): on, off, or auto, where this processor lacks PAuth")
	fl.Parse(args)
	if *firmware == "" || *root == "" || *ikernel == "" {
		usage()
	}
	pac, err := pacWanted(*pacMode)
	if err != nil {
		return err
	}
	img := func(name string) string { return filepath.Join(*firmware, name) }
	if err := os.RemoveAll(*root); err != nil {
		return err
	}

	// The System volume, with what restore leaves of the Data volume under private/var.
	step("system")
	im, err := openImage(img(systemImage))
	if err != nil {
		return err
	}
	// The volume's root has a .file (a placeholder of the APFS driver's) no root has.
	err = extract(im, "", *root, func(rel string) bool { return rel == ".file" }, progressBytes)
	im.Close()
	if err != nil {
		return fmt.Errorf("system volume: %w", err)
	}

	// The OS cryptex, where the System volume's System/Cryptexes/OS points.
	step("cryptex")
	im, err = openImage(img(cryptexImage))
	if err != nil {
		return err
	}
	err = extract(im, "", filepath.Join(*root, "private/preboot/Cryptexes/OS"), nil, progressBytes)
	im.Close()
	if err != nil {
		return fmt.Errorf("OS cryptex: %w", err)
	}

	step("cache")
	if err := prepareCache(filepath.Join(*root, cacheDir),
		func(done, total int) { fmt.Printf("progress %d %d\n", done, total) }); err != nil {
		return fmt.Errorf("shared cache: %w", err)
	}

	// A processor without pointer authentication: the cache and the root's Mach-Os rewritten.
	if pac {
		step("pac")
		var c pacCounts
		if err := rewriteRootPAC(*root, &c, func(done, total int) { fmt.Printf("progress %d %d\n", done, total) }); err != nil {
			return fmt.Errorf("pac: %w", err)
		}
		fmt.Fprintln(os.Stderr, "pac:", c.String())
	}

	step("registry")
	reg := filepath.Join(*root, "System/Library/Caches/idroid/registry.bin")
	if err := os.MkdirAll(filepath.Dir(reg), 0o755); err != nil {
		return err
	}
	if err := makeRegistry(img(deviceTree), reg); err != nil {
		return fmt.Errorf("registry: %w", err)
	}

	step("data")
	if err := prepareData(*root, *ikernel, false); err != nil {
		return fmt.Errorf("data volume: %w", err)
	}

	// What scripts/demo.sh marks a root it installed with.
	for _, f := range []string{".system-volume", "private/var/.data-volume"} {
		if err := os.WriteFile(filepath.Join(*root, f), nil, 0o644); err != nil {
			return err
		}
	}
	if !*keep {
		for _, name := range []string{systemImage, cryptexImage} {
			os.Remove(img(name))
			os.Remove(img(name) + ".key")
		}
	}
	step("done")
	return nil
}

func step(name string) { fmt.Println("step", name) }

func progressBytes(files, bytes int64) { fmt.Printf("progress %d %d\n", bytes, files) }

func writePlist(path string, v any) error {
	b, err := plist.Marshal(v, plist.BinaryFormat)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func lastLines(b []byte, n int) string {
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return string(bytes.Join(lines, []byte("\n")))
}
