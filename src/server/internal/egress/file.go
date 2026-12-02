package egress

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
)

// The files this package shares cross a trust line. Egress reads the scope
// file the server writes, and the server reads the refusal log that egress,
// which handles every scanner's traffic, writes. So no operation follows a
// symbolic link out of its directory, every file is opened without waiting
// and refused unless it is a regular file, and every read is capped.
//
// These helpers are a private copy of the ones in scanner/job. The two
// subsystems do not import each other, and two uses do not make a shared
// package yet (HRA 4.1).

// inDir runs fn on dir opened as an os.Root, which refuses every path and
// link that leads outside it.
func inDir(dir string, fn func(*os.Root) error) error {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer r.Close()
	return fn(r)
}

// readCapped reads the named file whole, refusing one larger than limit
// bytes. ok is false when the file does not exist.
func readCapped(r *os.Root, name string, limit int64) (b []byte, ok bool, err error) {
	f, err := openRegular(r, name, os.O_RDONLY)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	b, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %w", name, err)
	}
	if int64(len(b)) > limit {
		return nil, false, fmt.Errorf("%s is larger than %d bytes", name, limit)
	}
	return b, true, nil
}

// writeFile writes b to the named file through a temporary file and a rename,
// so a reader never sees half of it, and the rename replaces whatever the
// name held, a planted FIFO included.
func writeFile(r *os.Root, name string, b []byte) error {
	// One writer per file, so a fixed temporary name cannot collide. A write
	// that fails leaves it for the next write to replace.
	tmp := name + ".tmp"
	f, err := openRegular(r, tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	if err := errors.Join(werr, f.Close()); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	return r.Rename(tmp, name)
}

// openRegular opens the named file with flag and refuses it unless it is a
// regular file. Without nonblock, opening a FIFO waits for its other end,
// forever if the other side planted it.
func openRegular(r *os.Root, name string, flag int) (*os.File, error) {
	f, err := r.OpenFile(name, flag|nonblock, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", name)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}
