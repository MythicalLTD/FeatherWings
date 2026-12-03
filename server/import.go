package server

import (
	stderrors "errors"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"emperror.dev/errors"
	"github.com/apex/log"
	"github.com/mythicalltd/featherwings/environment"
	"github.com/mythicalltd/featherwings/remote"
	"github.com/mythicalltd/featherwings/server/filesystem"
	"github.com/pkg/sftp"
	"github.com/secsy/goftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Import imports server files from a remote SFTP or FTP server.
func (s *Server) Import(sync bool, user string, password string, hote string, port int, srclocation string, dstlocation string, Type string) error {
	if sync {
		s.Log().Info("syncing server state with remote source before executing import process")
		if err := s.Sync(); err != nil {
			return err
		}
	}

	var err error
	s.Events().Publish(ImportStartedEvent, "")
	if Type == "ftp" || port == 21 {
		err = s.internalImportFtp(user, password, hote, port, srclocation, dstlocation)

	} else {
		err = s.internalImport(user, password, hote, port, srclocation, dstlocation)

	}

	// Ensure that the server is marked as offline at this point, otherwise you end up
	// with a blank value which is a bit confusing.
	s.Environment.SetState(environment.ProcessOfflineState)

	// Prepare error message for panel notification
	var errorMessage string
	if err != nil {
		errorMessage = err.Error()
	}

	// Notify panel of import status with detailed error information
	s.Log().WithField("was_successful", err == nil).Debug("notifying panel of server import state")
	if serr := s.SyncImportState(err == nil, errorMessage); serr != nil {
		if !remote.IsRequestError(serr) {
			s.Log().WithFields(log.Fields{
				"server": s.ID(),
				"error":  serr,
			}).Error("failed to notify panel of import status due to wings error")
		} else {
			s.Log().WithField("error", serr).Warn("failed to notify panel of server import state")
		}
	} else {
		s.Log().WithField("was_successful", err == nil).Info("notified panel of server import state")
	}

	// Push an event to the websocket so we can auto-refresh the information in the panel once
	// the import is completed.
	s.Events().Publish(ImportCompletedEvent, "")

	return err
}

// ImportNew imports server files from a remote SFTP or FTP server.
// If Wipe is true, the destination directory will be cleared before importing.
// safeImportPath resolves a panel-supplied destination inside the server
// directory and refuses values that would leave it (the import runs as root, so
// "../../etc/cron.d" must never reach os.RemoveAll or os.Create).
func (s *Server) safeImportPath(dstlocation string) (string, error) {
	return resolveImportPath(s.Filesystem().Path(), dstlocation)
}

// resolveImportPath is the pure part of safeImportPath so it can be unit tested.
func resolveImportPath(base, dstlocation string) (string, error) {
	base = filepath.Clean(base)
	cleaned := filepath.Clean(filepath.Join(base, filepath.FromSlash(dstlocation)))
	if cleaned != base && !strings.HasPrefix(cleaned, base+string(os.PathSeparator)) {
		return "", errors.New("server/import: destination path escapes the server directory")
	}

	return cleaned, nil
}

func (s *Server) ImportNew(user string, password string, hote string, port int, srclocation string, dstlocation string, Type string, Wipe bool) error {
	if s.Environment.State() != environment.ProcessOfflineState {
		s.Log().Debug("waiting for server instance to enter a stopped state")
		if err := s.Environment.WaitForStop(s.Context(), time.Second*10, true); err != nil {
			return err
		}
	}

	// Validate destination path
	if err := s.Filesystem().IsIgnored(dstlocation); err != nil {
		return errors.Wrap(err, "server/import: destination path is not allowed")
	}

	// Get the full destination path (refused when it would leave the server dir)
	cleaned, err := s.safeImportPath(dstlocation)
	if err != nil {
		return err
	}

	if Wipe {
		s.Log().Info("wiping destination directory before import")
		if err := s.wipeImportDestination(cleaned); err != nil {
			s.Log().WithField("error", err).Warn("failed to remove existing files during wipe")
		}
		if err := s.newImportTarget(cleaned).mkdir(); err != nil {
			return errors.Wrap(err, "server/import: failed to create destination directory")
		}
	}

	// Normalize destination location
	if !strings.HasSuffix(dstlocation, "/") {
		dstlocation = dstlocation + "/"
	}

	// Normalize source location based on type
	if Type == "sftp" {
		if !strings.HasPrefix(srclocation, "/") {
			srclocation = "/" + srclocation
		}
		if !strings.HasSuffix(srclocation, "/") {
			srclocation = srclocation + "/"
		}
	} else {
		if !strings.HasPrefix(srclocation, "/") {
			srclocation = "/" + srclocation
		}
	}

	return s.Import(true, user, password, hote, port, srclocation, dstlocation, Type)
}

/*
*
*
*	ONLY FOR SFTP
*
*
 */
// importTarget writes imported files below the destination folder through the
// server filesystem, so that they stay inside the server folder even when a
// path contains a symlink, follow the file denylist, count against the disk
// limit and are owned by the server user.
type importTarget struct {
	fs   *filesystem.Filesystem
	base string
}

// newImportTarget returns the target for the destination folder, given as the
// absolute path returned by safeImportPath.
func (s *Server) newImportTarget(cleaned string) importTarget {
	rel, err := filepath.Rel(s.Filesystem().Path(), cleaned)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		// safeImportPath already refused these, never write outside the root.
		rel = "."
	}
	return importTarget{fs: s.Filesystem(), base: path.Clean("/" + filepath.ToSlash(rel))}
}

// path returns the path below the server root for the given parts below the
// destination folder.
func (t importTarget) path(parts ...string) string {
	return path.Join(append([]string{t.base}, parts...)...)
}

func (t importTarget) mkdir(parts ...string) error {
	p := t.path(parts...)
	if p == "/" {
		return nil
	}
	if err := t.fs.IsIgnored(p + "/"); err != nil {
		return err
	}
	return t.fs.CreateDirectory(path.Base(p), path.Dir(p))
}

// allowed reports whether the file at the given parts below the destination
// folder may be written, which is false for files on the denylist. It is
// checked before the remote file is read, so denied files are never read.
func (t importTarget) allowed(parts ...string) bool {
	p := t.path(parts...)
	if err := t.fs.IsIgnored(p); err != nil {
		log.WithField("path", p).Debug("server/import: skipping file on the denylist")
		return false
	}
	return true
}

// write writes the contents of r to the file at the given parts below the
// destination folder. Files on the denylist are skipped.
func (t importTarget) write(r io.Reader, parts ...string) error {
	p := t.path(parts...)
	if !t.allowed(parts...) {
		return nil
	}
	_, err := t.fs.WriteFrom(p, r)
	return err
}

// writeFunc is like write for a source that writes the contents to a writer.
func (t importTarget) writeFunc(fn func(w io.Writer) error, parts ...string) error {
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := fn(pw)
		_ = pw.CloseWithError(err)
		done <- err
	}()
	err := t.write(pr, parts...)
	// Stop the source if the file could not be written, or was skipped.
	_ = pr.CloseWithError(io.ErrClosedPipe)
	if serr := <-done; err == nil && serr != nil && !errors.Is(serr, io.ErrClosedPipe) {
		err = serr
	}
	return err
}

// validImportName reports whether a name returned by the remote server can be
// used as a single path element.
func validImportName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\\x00")
}

// wipeImportDestination removes the contents of the destination folder, given
// as the absolute path returned by safeImportPath.
func (s *Server) wipeImportDestination(cleaned string) error {
	t := s.newImportTarget(cleaned)
	if t.base == "/" {
		return s.Filesystem().TruncateRootDirectory()
	}
	return s.Filesystem().Delete(t.base)
}

// Internal import function used to simplify reporting back to the Panel.
func (s *Server) internalImport(user string, password string, hote string, port int, srclocation string, dstlocation string) error {

	s.Log().Info("beginning import process for server")
	if err := s.ServerImporter(user, password, hote, port, srclocation, dstlocation); err != nil {
		return err
	}
	s.Log().Info("completed import process for server")
	return nil
}

// importHostKeyCallback builds a host-key callback for SFTP imports. If the
// target host is present in ~/.ssh/known_hosts its key is verified strictly; if
// the host is unknown the connection proceeds as before (the panel does not yet
// supply a fingerprint) but a prominent warning is logged so the insecure
// connection is visible. A key *mismatch* for a known host is rejected.
func importHostKeyCallback(s *Server, hote string) ssh.HostKeyCallback {
	logger := s.Log().WithField("host", hote)

	if home, err := os.UserHomeDir(); err == nil {
		knownHostsPath := filepath.Join(home, ".ssh", "known_hosts")
		if checker, err := knownhosts.New(knownHostsPath); err == nil {
			return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
				if err := checker(hostname, remote, key); err != nil {
					var keyErr *knownhosts.KeyError
					if stderrors.As(err, &keyErr) && len(keyErr.Want) == 0 {
						logger.Warnf("insecure host key: %s not in known_hosts, accepting any host key", knownhosts.Normalize(hostname))
						return nil
					}
					return errors.Wrapf(err, "server/import: host key verification failed for %s", knownhosts.Normalize(hostname))
				}
				return nil
			}
		}
	}

	logger.Warn("insecure host key: known_hosts unavailable, accepting any host key")
	return ssh.InsecureIgnoreHostKey()
}

func (s *Server) ServerImporter(user string, password string, hote string, port int, srclocation string, dstlocation string) error {
	config := ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
		},
		HostKeyCallback: importHostKeyCallback(s, hote),
	}

	// Get the full destination path (refused when it would leave the server dir)
	cleaned, err := s.safeImportPath(dstlocation)
	if err != nil {
		return err
	}
	target := s.newImportTarget(cleaned)
	if err := target.mkdir(); err != nil {
		return errors.Wrap(err, "server/import: failed to create destination directory")
	}

	addr := net.JoinHostPort(hote, strconv.Itoa(port))
	s.Log().WithField("address", addr).Info("connecting to SFTP server")

	// Connect to server
	conn, err := ssh.Dial("tcp", addr, &config)
	if err != nil {
		return errors.Wrapf(err, "server/import: failed to connect to [%s]", addr)
	}
	defer conn.Close()

	sc, err := sftp.NewClient(conn)
	if err != nil {
		return errors.Wrap(err, "server/import: unable to start SFTP subsystem")
	}
	defer sc.Close()

	return importSftpDirectory(target, sc, srclocation)
}

// importSftpDirectory copies the remote folder dir, which ends with a slash,
// and everything below it. Files are written to the same path below the
// destination, which includes the source location.
func importSftpDirectory(target importTarget, sc *sftp.Client, dir string) error {
	files, err := sc.ReadDir(dir)
	if err != nil {
		return errors.Wrapf(err, "server/import: unable to list remote directory: %s", dir)
	}

	for _, f := range files {
		name := f.Name()
		if !validImportName(name) {
			return errors.Errorf("server/import: remote directory %s contains an invalid name: %q", dir, name)
		}

		if f.IsDir() {
			// Create directory and recursively process its contents
			if err := target.mkdir(dir, name); err != nil {
				return errors.Wrapf(err, "server/import: failed to create directory: %s", path.Join(dir, name))
			}
			if err := importSftpDirectory(target, sc, dir+name+"/"); err != nil {
				return err
			}
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			// Copy the file a remote symlink points to, but never follow a
			// symlink to a folder, which could loop.
			st, err := sc.Stat(dir + name)
			if err != nil {
				// A link that points nowhere is skipped, anything else stops
				// the import rather than leaving files out silently.
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return errors.Wrapf(err, "server/import: unable to inspect remote file: %s", dir+name)
			}
			if !st.Mode().IsRegular() {
				continue
			}
		} else if !f.Mode().IsRegular() {
			continue
		}
		if !target.allowed(dir, name) {
			continue
		}
		if err := downloadFileFromSftpServer(target, sc, dir, name); err != nil {
			return err
		}
	}
	return nil
}

func downloadFileFromSftpServer(target importTarget, sc *sftp.Client, dir string, name string) error {
	remotePath := dir + name
	srcFile, err := sc.OpenFile(remotePath, os.O_RDONLY)
	if err != nil {
		return errors.Wrapf(err, "server/import: unable to open remote file: %s", remotePath)
	}
	defer srcFile.Close()

	if err := target.write(srcFile, dir, name); err != nil {
		return errors.Wrapf(err, "server/import: unable to download remote file: %s", remotePath)
	}
	return nil
}

func (s *Server) SyncImportState(successful bool, errorMessage string) error {
	status := remote.ImportStatusRequest{
		Successful: successful,
	}
	if !successful && errorMessage != "" {
		status.Error = errorMessage
	}
	return s.client.SetImportStatus(s.Context(), s.ID(), status)
}

/*
*
*
*
*
*
*	ONLY FOR FTP
*
*
*
*
*
*
*

 */
// Internal import function used to simplify reporting back to the Panel.
func (s *Server) internalImportFtp(user string, password string, hote string, port int, srclocation string, dstlocation string) error {

	s.Log().Info("beginning import process for server")
	if err := s.ServerImporterFtp(user, password, hote, port, srclocation, dstlocation); err != nil {
		return err
	}
	s.Log().Info("completed import process for server")
	return nil
}

func (s *Server) ServerImporterFtp(user string, password string, hote string, port int, srclocation string, dstlocation string) error {
	config := goftp.Config{
		User:               user,
		Password:           password,
		ConnectionsPerHost: 10,
		Timeout:            10 * time.Second,
	}

	// Get the full destination path (refused when it would leave the server dir)
	cleaned, err := s.safeImportPath(dstlocation)
	if err != nil {
		return err
	}
	target := s.newImportTarget(cleaned)
	if err := target.mkdir(); err != nil {
		return errors.Wrap(err, "server/import: failed to create destination directory")
	}

	addr := net.JoinHostPort(hote, strconv.Itoa(port))
	s.Log().WithField("address", addr).Info("connecting to FTP server")

	// Connect to server
	sc, err := goftp.DialConfig(config, addr)
	if err != nil {
		return errors.Wrapf(err, "server/import: failed to connect to [%s]", addr)
	}
	defer sc.Close()

	return importFtpDirectory(target, sc, srclocation, "")
}

// importFtpDirectory copies the remote folder dir, relative to srclocation and
// either empty or ending with a slash, and everything below it. Files are
// written to the same path below the destination.
func importFtpDirectory(target importTarget, sc *goftp.Client, srclocation string, dir string) error {
	remoteDir := "." + srclocation
	if dir != "" {
		remoteDir = "./" + srclocation + "/" + dir
	}
	files, err := sc.ReadDir(remoteDir)
	if err != nil {
		return errors.Wrapf(err, "server/import: unable to list remote FTP directory: %s", remoteDir)
	}

	for _, f := range files {
		name := f.Name()
		if !validImportName(name) {
			return errors.Errorf("server/import: remote directory %s contains an invalid name: %q", remoteDir, name)
		}

		if f.IsDir() {
			// Create directory and recursively process its contents
			if err := target.mkdir(dir, name); err != nil {
				return errors.Wrapf(err, "server/import: failed to create directory: %s", path.Join(dir, name))
			}
			if err := importFtpDirectory(target, sc, srclocation, dir+name+"/"); err != nil {
				return err
			}
			continue
		}
		if !target.allowed(dir, name) {
			continue
		}
		remotePath := "." + srclocation + "/" + dir + name
		if err := target.writeFunc(func(w io.Writer) error { return sc.Retrieve(remotePath, w) }, dir, name); err != nil {
			return errors.Wrapf(err, "server/import: unable to download remote file: %s", remotePath)
		}
	}
	return nil
}
