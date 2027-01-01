package pwsafe

import (
	"errors"
	"os"
	"path/filepath"
)

//OpenPWSafeFile Opens a password safe v3 file and decrypts with the supplied password
func OpenPWSafeFile(dbPath string, passwd string) (*V3, error) {
	var db V3

	// Open the file
	f, err := os.Open(dbPath)
	if err != nil {
		return &db, err
	}
	defer f.Close()

	_, err = db.Decrypt(f, passwd)

	db.LastSavePath = dbPath

	return &db, err
}

// WritePWSafeFile writes a pwsafe.V3 database to disk atomically with 0600 permissions,
// using either the specified path or LastSavePath.
func WritePWSafeFile(v3db *V3, path string) error {
	if v3db == nil {
		return errors.New("database is nil")
	}
	savePath := path
	if savePath == "" {
		savePath = v3db.LastSavePath
	}
	if savePath == "" {
		return errors.New("save path is empty")
	}

	staged, err := v3db.encryptStaged()
	if err != nil {
		return err
	}
	defer staged.clearSecrets()

	tmpFile, err := os.CreateTemp(filepath.Dir(savePath), ".gopwsafe-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(staged.data); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, savePath); err != nil {
		return err
	}
	cleanup = false

	// Best-effort parent directory sync for rename durability on POSIX filesystems.
	if dirFile, err := os.Open(filepath.Dir(savePath)); err == nil {
		_ = dirFile.Sync()
		_ = dirFile.Close()
	}

	v3db.commitEncrypted(staged)
	if path != "" {
		v3db.LastSavePath = path
	}
	return nil
}
