package main

/*
#include <stdlib.h>
#include "vfs.h"
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"syscall"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
)

// The power-cut model. A power cut keeps a file's contents only as of its last fsync, and a directory's
// entries only as of the last fsync of that directory; anything after may be lost, and each directory
// change may be lost or kept on its own. The model starts from the run's files as they are (all
// durable), follows every sync Bridge and SQLite make, and at the chosen event writes several disk
// images a cut there could leave, then kills the process. The driver checks every image.
//
// It is pessimistic about contents (an unsynced write is lost whole, except in the one image that
// keeps everything) and enumerates directory changes one at a time rather than every subset.

// maxSingleChanges bounds the images that keep or lose one directory change on its own.
const maxSingleChanges = 12

const imagesDir = "images"

type entry struct {
	ino uint64
	dir bool
}

type powerModel struct {
	mu      sync.Mutex
	runDir  string
	roots   []string // the volume roots, assumed to survive
	listing map[uint64]map[string]entry
	content map[uint64][]byte
	events  []string
	cutAt   int // -1: only list the events
	// onCut, when set, replaces the model: nothing is scanned or copied, and at the chosen event the
	// process hands the cut to a real block device (blockcut mode) instead of writing images.
	onCut func(event string)
}

var model *powerModel

//export crashcheckVFSEvent
func crashcheckVFSEvent(kind C.int, path *C.char, flag C.int) {
	if model == nil {
		return
	}
	p := C.GoString(path)
	switch kind {
	case C.CRASHCHECK_SYNC:
		model.event("sqlite-sync "+filepath.Base(p), func() {
			model.snapshot(p)
			if flag != 0 {
				model.dirsync(filepath.Dir(p))
			}
		})
	case C.CRASHCHECK_DELETE:
		model.event("sqlite-delete "+filepath.Base(p), func() {
			if flag != 0 {
				model.dirsync(filepath.Dir(p))
			}
		})
	}
}

// startPowerModel scans the run's volumes as the durable starting state, installs the reporting VFS
// and the durable recorder. It must run before any database is opened.
func startPowerModel(runDir string, roots []string, cutAt int, onCut func(event string)) (restore func(), err error) {
	m := &powerModel{runDir: runDir, roots: roots, listing: map[uint64]map[string]entry{},
		content: map[uint64][]byte{}, cutAt: cutAt, onCut: onCut}
	for _, r := range roots {
		if onCut != nil {
			break
		}
		if err := m.scan(r); err != nil {
			return nil, err
		}
	}
	if rc := C.crashcheck_register_vfs(); rc != 0 {
		return nil, fmt.Errorf("register the power-cut VFS: SQLite code %d", int(rc))
	}
	model = m
	return durable.SetHooks(durable.Hooks{Record: func(op durable.Op) {
		m.event(op.Kind+" "+filepath.Base(op.Path), func() {
			switch op.Kind {
			case "filesync":
				m.snapshot(op.Path)
			case "dirsync":
				m.dirsync(op.Path)
			}
		})
	}}), nil
}

func inode(path string) (entry, bool) {
	info, err := os.Lstat(path)
	if err != nil {
		return entry{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return entry{}, false
	}
	return entry{ino: uint64(st.Ino), dir: info.IsDir()}, true //nolint:unconvert // the type differs by system
}

func list(dir string) map[string]entry {
	out := map[string]entry{}
	names, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, n := range names {
		if e, ok := inode(filepath.Join(dir, n.Name())); ok {
			out[n.Name()] = e
		}
	}
	return out
}

func (m *powerModel) scan(dir string) error {
	e, ok := inode(dir)
	if !ok {
		return fmt.Errorf("power model: %s is missing", dir)
	}
	l := list(dir)
	m.listing[e.ino] = l
	for name, c := range l {
		p := filepath.Join(dir, name)
		if c.dir {
			if err := m.scan(p); err != nil {
				return err
			}
			continue
		}
		b, err := os.ReadFile(p) //nolint:gosec // the harness's own work directory
		if err != nil {
			return err
		}
		m.content[c.ino] = b
	}
	return nil
}

func (m *powerModel) snapshot(path string) {
	e, ok := inode(path)
	if !ok {
		return
	}
	if b, err := os.ReadFile(path); err == nil { //nolint:gosec // the harness's own work directory
		m.content[e.ino] = b
	}
}

func (m *powerModel) dirsync(dir string) {
	if e, ok := inode(dir); ok {
		m.listing[e.ino] = list(dir)
	}
}

// event applies one change to the model, then cuts the power if this is the chosen event.
func (m *powerModel) event(name string, apply func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.onCut == nil {
		apply()
	}
	m.events = append(m.events, name)
	if len(m.events)-1 != m.cutAt {
		return
	}
	if m.onCut != nil {
		m.onCut(name) // does not return
	}
	if err := m.writeImages(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "power model:", err)
		os.Exit(3)
	}
	_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	select {}
}

type change struct {
	dir  uint64
	name string
}

// current is the real file system now: each reachable directory's entries, and a path per inode.
type current struct {
	listing map[uint64]map[string]entry
	path    map[uint64]string
}

func (m *powerModel) current() current {
	c := current{listing: map[uint64]map[string]entry{}, path: map[uint64]string{}}
	var walk func(string)
	walk = func(dir string) {
		e, ok := inode(dir)
		if !ok {
			return
		}
		l := list(dir)
		c.listing[e.ino], c.path[e.ino] = l, dir
		for name, x := range l {
			p := filepath.Join(dir, name)
			c.path[x.ino] = p
			if x.dir {
				walk(p)
			}
		}
	}
	for _, r := range m.roots {
		walk(r)
	}
	return c
}

// lists returns a directory's durable and current entries; a directory gone from the file system
// keeps its durable ones.
func (m *powerModel) lists(cur current, dir uint64) (durableList, currentList map[string]entry) {
	durableList = m.listing[dir]
	currentList, ok := cur.listing[dir]
	if !ok {
		currentList = durableList
	}
	return durableList, currentList
}

func (m *powerModel) changes(cur current) []change {
	var out []change
	seen := map[uint64]bool{}
	var visit func(uint64)
	visit = func(dir uint64) {
		if seen[dir] {
			return
		}
		seen[dir] = true
		d, c := m.lists(cur, dir)
		names := map[string]bool{}
		for n := range d {
			names[n] = true
		}
		for n := range c {
			names[n] = true
		}
		sorted := make([]string, 0, len(names))
		for n := range names {
			sorted = append(sorted, n)
		}
		sort.Strings(sorted)
		for _, n := range sorted {
			de, dok := d[n]
			ce, cok := c[n]
			if dok != cok || de != ce {
				out = append(out, change{dir, n})
			}
			for _, e := range []entry{de, ce} {
				if e.dir {
					visit(e.ino)
				}
			}
		}
	}
	for _, r := range m.roots {
		if e, ok := inode(r); ok {
			visit(e.ino)
		}
	}
	return out
}

type image struct {
	name           string
	keepCurrent    func(change) bool
	currentContent bool
}

func (m *powerModel) writeImages() error {
	cur := m.current()
	changes := m.changes(cur)
	none := func(change) bool { return false }
	all := func(change) bool { return true }
	images := []image{
		{"all-lost", none, false},
		{"entries-kept", all, false},
		{"all-kept", all, true},
	}
	for i, c := range changes {
		if i == maxSingleChanges {
			break
		}
		c := c
		images = append(images,
			image{"lost-but-" + strconv.Itoa(i), func(x change) bool { return x == c }, false},
			image{"kept-but-" + strconv.Itoa(i), func(x change) bool { return x != c }, false})
	}
	state, err := os.ReadFile(filepath.Join(m.runDir, stateFile))
	if err != nil {
		return err
	}
	for _, img := range images {
		out := filepath.Join(m.runDir, imagesDir, img.name)
		for _, r := range m.roots {
			e, ok := inode(r)
			if !ok {
				return errors.New("a volume root is gone")
			}
			if err := m.build(cur, img, e.ino, filepath.Join(out, filepath.Base(r))); err != nil {
				return err
			}
		}
		if err := os.WriteFile(filepath.Join(out, stateFile), state, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (m *powerModel) build(cur current, img image, dir uint64, to string) error {
	if err := os.MkdirAll(to, 0o700); err != nil {
		return err
	}
	d, c := m.lists(cur, dir)
	names := map[string]bool{}
	for n := range d {
		names[n] = true
	}
	for n := range c {
		names[n] = true
	}
	for n := range names {
		pick := d
		if img.keepCurrent(change{dir, n}) {
			pick = c
		}
		e, ok := pick[n]
		if !ok {
			continue
		}
		p := filepath.Join(to, n)
		if e.dir {
			if err := m.build(cur, img, e.ino, p); err != nil {
				return err
			}
			continue
		}
		b := m.content[e.ino]
		if img.currentContent {
			if src, ok := cur.path[e.ino]; ok {
				if now, err := os.ReadFile(src); err == nil { //nolint:gosec // the harness's own work directory
					b = now
				}
			}
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (m *powerModel) eventList() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return json.Marshal(m.events)
}
