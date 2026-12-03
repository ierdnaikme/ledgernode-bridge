package link

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// ChildFD is the descriptor on which a child started by Start finds its end of the link.
const ChildFD = 3

// Child is a process started with Start and the link to it.
type Child struct {
	*Link
	cmd *exec.Cmd
}

// Start runs the program at path, which must be absolute, with args and no shell. The child finds its
// end of a new socketpair at descriptor ChildFD (see Inherited); its standard input is empty and its
// output goes to this process's. env nil passes this process's environment on.
func Start(path string, args, env []string) (*Child, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("link: program path %q is not absolute", path)
	}
	mine, theirs, err := Pair()
	if err != nil {
		return nil, err
	}
	l, err := New(mine)
	if err != nil {
		_ = theirs.Close()
		return nil, err
	}
	cmd := exec.Command(path, args...) //nolint:gosec,noctx // the program is this binary; the child's life is the link's
	cmd.Env = env
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = []*os.File{theirs} // descriptor 3 in the child
	err = cmd.Start()
	_ = theirs.Close()
	if err != nil {
		_ = l.Close()
		return nil, fmt.Errorf("link: start %s: %w", filepath.Base(path), err)
	}
	return &Child{Link: l, cmd: cmd}, nil
}

// Pid is the child's process id.
func (c *Child) Pid() int { return c.cmd.Process.Pid }

// Kill ends the child at once.
func (c *Child) Kill() error { return c.cmd.Process.Kill() }

// Wait waits for the child to exit and closes the link.
func (c *Child) Wait() error {
	err := c.cmd.Wait()
	_ = c.Close()
	return err
}

// Inherited returns the link a process started by Start finds at descriptor ChildFD. It refuses a
// descriptor that is not a socket, as when someone runs the child's command by hand.
func Inherited() (*Link, error) {
	f := os.NewFile(ChildFD, "link")
	if f == nil {
		return nil, errors.New("link: no descriptor 3")
	}
	l, err := New(f)
	if err != nil {
		return nil, fmt.Errorf("link: descriptor %d: %w", ChildFD, err)
	}
	return l, nil
}
