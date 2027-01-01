package pwsafe

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type failingWriter struct {
	err error
}

func (w failingWriter) Write(_ []byte) (int, error) {
	return 0, w.err
}

// TestSaveSimpleDB - save simple DB, reopen and verify contents match the original but keys don't
func TestSaveSimpleDB(t *testing.T) {
	// This test relies on the simple password db found at ./test_db/simple.dat
	source, err := OpenPWSafeFile("./test_dbs/simple.dat", "password")
	assert.Nil(t, err)

	//Set a new password, save a copy, open it and compare with the source
	source.SetPassword("passwordcopy")
	copyPath := "./test_dbs/simple-copy.dat"
	err = WritePWSafeFile(source, copyPath)
	defer os.Remove(copyPath)
	assert.Nil(t, err)
	dest, err := OpenPWSafeFile("./test_dbs/simple-copy.dat", "passwordcopy")
	assert.Nil(t, err)

	equal, err := source.Equal(dest)
	assert.NoError(t, err)
	assert.True(t, equal)

	// Reopen the original and verify keys have changed but content is the same
	orig, err := OpenPWSafeFile("./test_dbs/simple.dat", "password")
	assert.Nil(t, err)

	// On write dest gets version set but orig doesn't have it so just set to the same here
	orig.Header.Version = dest.Header.Version
	orig.Header.UUID = dest.Header.UUID
	// I expect the stretchedkey, salt, encryption key, hmac key and CBCIV to have changed
	// iter changes also but won't necessarily always.
	equal, err = orig.Equal(dest)
	assert.Nil(t, err)
	assert.Equal(t, true, equal)
}

func TestSaveEmptyDB(t *testing.T) {
	newDB := NewV3("", "password") // Path is empty, password is "password"
	newDB.Header.Name = "TestEmptyDB"
	emptySavePath := "./test_dbs/empty_new_save_test.dat"
	newDB.LastSavePath = emptySavePath // Though WritePWSafeFile takes path explicitly

	err := WritePWSafeFile(newDB, emptySavePath)
	assert.Nil(t, err)
	defer os.Remove(emptySavePath)

	loadedDB, err := OpenPWSafeFile(emptySavePath, "password")
	assert.Nil(t, err)

	assert.Equal(t, 0, len(loadedDB.Records), "Opened empty DB should have 0 records")
	assert.Equal(t, "TestEmptyDB", loadedDB.Header.Name, "Header.Name mismatch")

	// For Equal check, align fields modified by WritePWSafeFile
	// WritePWSafeFile updates Header.Version and Header.LastSave
	// It does not change UUID of an existing DB struct, and for a new DB, NewV3 sets it.
	newDB.Header.Version = loadedDB.Header.Version
	newDB.Header.LastSave = loadedDB.Header.LastSave
	// UUID should be the same as newDB's UUID was set by NewV3 and WritePWSafeFile doesn't change it.

	equal, err := newDB.Equal(loadedDB)
	assert.Nil(t, err)
	assert.True(t, equal, "Original empty DB and loaded empty DB should be equal after aligning version and lastSave")
}

func TestConsecutiveSaves(t *testing.T) {
	originalPath := "./test_dbs/simple.dat"
	save1Path := "./test_dbs/consecutive_save_1.dat"
	save2Path := "./test_dbs/consecutive_save_2.dat"

	// 1. Load an existing test database
	origDb, err := OpenPWSafeFile(originalPath, "password")
	assert.Nil(t, err, "Failed to open original simple.dat")

	// 2. Save it immediately to a new temporary file
	// WritePWSafeFile will update origDb.Header.LastSave and origDb.Header.Version in-memory
	// So, to compare later, we might need a deep copy or reload origDb if we want to compare to pristine state.
	// For now, let's use the potentially modified origDb for the first comparison.
	err = WritePWSafeFile(origDb, save1Path)
	assert.Nil(t, err)
	defer os.Remove(save1Path)

	// 3. Open this newly saved file
	loadedDb1, err := OpenPWSafeFile(save1Path, "password")
	assert.Nil(t, err)

	// 4. Compare the just-opened DB with the original simple.dat
	//    origDb's Header.Version and Header.LastSave were updated by WritePWSafeFile.
	//    loadedDb1 has these new values. So they should be equal.
	//    UUID should not have changed.
	equal, err := origDb.Equal(loadedDb1)
	assert.Nil(t, err)
	assert.True(t, equal, "origDb (after save) and loadedDb1 should be equal")

	// 5. Make a change to loadedDb1
	var newRecord Record
	newRecord.Title = "NewConsecutiveRecord"
	newRecord.Username = "consecutive_user"
	newRecord.Password = "consecutive_pass"
	newRecord.Group = "ConsecutiveGroup"
	newRecordUUID := loadedDb1.SetRecord(newRecord) // This updates loadedDb1.LastMod

	// Keep a snapshot of loadedDb1's relevant state before the next save for later comparison
	// For Equal(), we need to align Version and LastSave after the next save.
	// The records map and other header fields in loadedDb1 are what we want to compare.
	// Let's create a temporary V3 struct or simply rely on direct field checks for newRecord.

	// 6. Save it again to a *different* temporary file
	// This will update loadedDb1.Header.Version and loadedDb1.Header.LastSave in memory
	err = WritePWSafeFile(loadedDb1, save2Path)
	assert.Nil(t, err)
	defer os.Remove(save2Path)

	// 7. Open consecutive_save_2.dat
	loadedDb2, err := OpenPWSafeFile(save2Path, "password")
	assert.Nil(t, err)

	// 8. Verify that the changes made in step 2e are present
	retrievedNewRecord, exists := loadedDb2.Records[newRecordUUID]
	assert.True(t, exists, "NewConsecutiveRecord not found in loadedDb2")
	assert.Equal(t, "consecutive_user", retrievedNewRecord.Username)
	assert.Equal(t, "consecutive_pass", retrievedNewRecord.Password)
	assert.Equal(t, "ConsecutiveGroup", retrievedNewRecord.Group)

	// 9. Compare loadedDb2 with the state of loadedDb1 (before it was saved to save2Path)
	//    loadedDb1's Header.Version and Header.LastSave were updated by the WritePWSafeFile to save2Path.
	//    So, loadedDb1 and loadedDb2 should be Equal directly.
	equal, err = loadedDb1.Equal(loadedDb2)
	assert.Nil(t, err)
	assert.True(t, equal, "loadedDb1 (after SetRecord and save) and loadedDb2 should be equal")

	// Also check that the original record from simple.dat is still there in loadedDb2
	_, oldRecordExists := loadedDb2.RecordByTitle("Test entry")
	assert.True(t, oldRecordExists, "Original 'Test entry' record not found in loadedDb2")
}

func TestAddRecordToPreviouslyEmptyDB(t *testing.T) {
	emptyDb1 := NewV3("", "password")
	emptyDb1.Header.Name = "TestAddAfterEmpty" // As per test description intent
	savePath1 := "./test_dbs/empty_for_add_1.dat"
	emptyDb1.LastSavePath = savePath1 // Set for consistency, though WritePWSafeFile takes path

	// 3. Save emptyDb1
	err := WritePWSafeFile(emptyDb1, savePath1)
	assert.Nil(t, err)
	defer os.Remove(savePath1)

	// 4. Open the saved database into loadedEmptyDb1
	loadedEmptyDb1, err := OpenPWSafeFile(savePath1, "password")
	assert.Nil(t, err)

	// 5. Verify loadedEmptyDb1 is empty
	assert.Equal(t, 0, len(loadedEmptyDb1.Records), "loadedEmptyDb1 should initially be empty")
	assert.Equal(t, "TestAddAfterEmpty", loadedEmptyDb1.Header.Name)

	// 6. Add a new record to loadedEmptyDb1
	var newRec Record
	newRec.Title = "NewRecordInEmpty"
	newRec.Username = "user1"
	newRec.Password = "pass1"
	newRec.Group = "GroupForNew"
	// Other fields will be default zero values, which is fine.
	newRecUUID := loadedEmptyDb1.SetRecord(newRec)

	// 7. Assert that loadedEmptyDb1 now contains 1 record
	assert.Equal(t, 1, len(loadedEmptyDb1.Records), "loadedEmptyDb1 should have 1 record after SetRecord")

	// 8. Set path for the next save
	savePath2 := "./test_dbs/empty_then_added_record.dat"
	// loadedEmptyDb1.LastSavePath will be updated by WritePWSafeFile if it's the same path.
	// If different, it's good practice to set it if that field is relied upon by the app,
	// but for WritePWSafeFile itself, the path argument is what matters.
	loadedEmptyDb1.LastSavePath = savePath2 // For clarity and if NeedsSave logic uses it post-save

	// 9. Save loadedEmptyDb1 (which now has one record)
	// This will update loadedEmptyDb1.Header.Version and loadedEmptyDb1.Header.LastSave in memory
	err = WritePWSafeFile(loadedEmptyDb1, savePath2)
	assert.Nil(t, err)
	defer os.Remove(savePath2)

	// 10. Open this second saved database into loadedDbWithRecord
	loadedDbWithRecord, err := OpenPWSafeFile(savePath2, "password")
	assert.Nil(t, err)

	// 11. Verify that loadedDbWithRecord contains the "NewRecordInEmpty" record
	assert.Equal(t, 1, len(loadedDbWithRecord.Records), "loadedDbWithRecord should have 1 record")
	retrievedRec, exists := loadedDbWithRecord.Records[newRecUUID]
	assert.True(t, exists, "NewRecordInEmpty should exist in loadedDbWithRecord")
	assert.Equal(t, "user1", retrievedRec.Username)
	assert.Equal(t, "pass1", retrievedRec.Password)
	assert.Equal(t, "GroupForNew", retrievedRec.Group)

	// 13. Use the .Equal() method to compare loadedEmptyDb1 and loadedDbWithRecord
	// After WritePWSafeFile, loadedEmptyDb1's Header.Version and Header.LastSave are updated
	// to match what was written to savePath2. So, loadedDbWithRecord should be Equal to it.
	equal, err := loadedEmptyDb1.Equal(loadedDbWithRecord)
	assert.Nil(t, err)
	assert.True(t, equal, "loadedEmptyDb1 (after SetRecord and save) and loadedDbWithRecord should be equal")
}

func TestNewV3(t *testing.T) {
	orig, err := OpenPWSafeFile("./test_dbs/simple.dat", "password")
	assert.Nil(t, err)
	origRec, ok := orig.RecordByTitle("Test entry")
	assert.True(t, ok)

	newDB := NewV3("", "password")
	var record Record
	record.UUID = origRec.UUID
	record.Title = "Test entry"
	record.Username = "test"
	record.Password = "password"
	record.Group = "test"
	record.URL = "http://test.com"
	record.Notes = "no notes"
	newDB.SetRecord(record)

	newPath := "./test_dbs/simple-new.dat"
	err = WritePWSafeFile(newDB, newPath)
	defer os.Remove(newPath)
	assert.Nil(t, err)

	readNew, err := OpenPWSafeFile("./test_dbs/simple-new.dat", "password")
	assert.Nil(t, err)

	// The UUID for these should be different since one was created fresh, check then set the same for comparison
	assert.NotEqual(t, orig.Header.UUID, readNew.Header.UUID)
	readNew.Header.UUID = orig.Header.UUID
	// On write version is set but orig doesn't have it so just set to the same here
	orig.Header.Version = readNew.Header.Version

	equal, err := orig.Equal(readNew)
	assert.Nil(t, err)
	assert.Equal(t, true, equal)
}

func TestPreserveUnknownFieldsRoundTrip(t *testing.T) {
	db := NewV3("UnknownFieldsDB", "password")
	db.Header.UnknownFields = []UnknownField{
		{Type: 0x12, Data: []byte("yubico-data")},
		{Type: 0xdf, Data: []byte{}},
		{Type: 0xfe, Data: []byte{0x01, 0x02, 0x03, 0x04}},
		{Type: 0xfe, Data: []byte{0x05, 0x06}},
	}

	recUUID := db.SetRecord(Record{
		Title:    "EntryWithUnknown",
		Username: "alice",
		Password: "secret",
		UnknownFields: []UnknownField{
			{Type: 0x1b, Data: []byte("TOTPSECRET")},
			{Type: 0x20, Data: []byte{}},
			{Type: 0xe1, Data: []byte{0x00, 0xff, 0x7f, 0x80}},
			{Type: 0xe1, Data: []byte("second-value")},
		},
	})

	// First encrypt/decrypt round trip (verifies HMAC and preservation)
	var buf1 bytes.Buffer
	require.NoError(t, db.Encrypt(&buf1))

	loaded1 := &V3{}
	_, err := loaded1.Decrypt(&buf1, "password")
	require.NoError(t, err)

	equal, err := db.Equal(loaded1)
	require.NoError(t, err)
	assert.True(t, equal)
	assert.Equal(t, db.Header.UnknownFields, loaded1.Header.UnknownFields)
	assert.Equal(t, db.Records[recUUID].UnknownFields, loaded1.Records[recUUID].UnknownFields)

	// Modify a known field on the loaded record, save again, and verify unknown fields survive
	rec := loaded1.Records[recUUID]
	rec.Notes = "updated notes"
	loaded1.SetRecord(rec)

	var buf2 bytes.Buffer
	require.NoError(t, loaded1.Encrypt(&buf2))

	loaded2 := &V3{}
	_, err = loaded2.Decrypt(&buf2, "password")
	require.NoError(t, err)

	equal, err = loaded1.Equal(loaded2)
	require.NoError(t, err)
	assert.True(t, equal)
	assert.Equal(t, db.Header.UnknownFields, loaded2.Header.UnknownFields)
	assert.Equal(t, db.Records[recUUID].UnknownFields, loaded2.Records[recUUID].UnknownFields)
	assert.Equal(t, "updated notes", loaded2.Records[recUUID].Notes)
}

func TestEncrypt_ErrorDoesNotMutateOrWrite(t *testing.T) {
	t.Run("Invalid header unknown field", func(t *testing.T) {
		db := NewV3("AtomicHeaderErr", "password")
		origLastSave := time.Now().Add(-time.Hour)
		db.Header.LastSave = origLastSave
		db.LastMod = time.Now()
		origVersion := db.Header.Version
		origLastSaveBy := bytes.Clone(db.Header.LastSaveBy)
		origEncKey := db.EncryptionKey
		origHMACKey := db.HMACKey
		origCBCIV := db.CBCIV
		origHMAC := db.HMAC

		db.Header.UnknownFields = []UnknownField{{Type: headerEndOfEntry, Data: []byte("bad")}}

		var buf bytes.Buffer
		err := db.Encrypt(&buf)
		require.Error(t, err)
		assert.Equal(t, 0, buf.Len(), "Encrypt must not write partial output on marshal error")
		assert.True(t, db.NeedsSave(), "NeedsSave must remain true after failed Encrypt")
		assert.Equal(t, origLastSave, db.Header.LastSave)
		assert.Equal(t, origVersion, db.Header.Version)
		assert.Equal(t, origLastSaveBy, db.Header.LastSaveBy)
		assert.Equal(t, origEncKey, db.EncryptionKey)
		assert.Equal(t, origHMACKey, db.HMACKey)
		assert.Equal(t, origCBCIV, db.CBCIV)
		assert.Equal(t, origHMAC, db.HMAC)
	})

	t.Run("Invalid record field", func(t *testing.T) {
		db := NewV3("AtomicRecordErr", "password")
		origLastSave := time.Now().Add(-time.Hour)
		db.Header.LastSave = origLastSave
		db.SetRecord(Record{
			Title:         "BadRec",
			Password:      "secret",
			UnknownFields: []UnknownField{{Type: recordPassword, Data: []byte("override")}},
		})

		var buf bytes.Buffer
		err := db.Encrypt(&buf)
		require.Error(t, err)
		assert.Equal(t, 0, buf.Len(), "Encrypt must not write partial output on record marshal error")
		assert.True(t, db.NeedsSave(), "NeedsSave must remain true after failed Encrypt")
		assert.Equal(t, origLastSave, db.Header.LastSave)
	})

	t.Run("WritePWSafeFile does not truncate existing file on marshal error", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "existing.psafe3")
		db := NewV3("ExistingDB", "password")
		db.SetRecord(Record{Title: "Valid", Password: "secret"})
		require.NoError(t, WritePWSafeFile(db, path))

		beforeBytes, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NotEmpty(t, beforeBytes)

		db.Header.UnknownFields = []UnknownField{{Type: headerName, Data: []byte("invalid")}}
		err = WritePWSafeFile(db, path)
		require.Error(t, err)

		afterBytes, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, beforeBytes, afterBytes, "Existing file must remain intact when WritePWSafeFile fails")
	})

	t.Run("Failing io.Writer does not mutate db", func(t *testing.T) {
		db := NewV3("WriterErrDB", "password")
		origLastSave := time.Now().Add(-time.Hour)
		db.Header.LastSave = origLastSave
		db.LastMod = time.Now()
		origVersion := db.Header.Version
		origLastSaveBy := bytes.Clone(db.Header.LastSaveBy)
		origEncKey := db.EncryptionKey
		origHMACKey := db.HMACKey
		origCBCIV := db.CBCIV
		origHMAC := db.HMAC

		writeErr := errors.New("simulated write failure")
		err := db.Encrypt(failingWriter{err: writeErr})
		require.ErrorIs(t, err, writeErr)
		assert.True(t, db.NeedsSave())
		assert.Equal(t, origLastSave, db.Header.LastSave)
		assert.Equal(t, origVersion, db.Header.Version)
		assert.Equal(t, origLastSaveBy, db.Header.LastSaveBy)
		assert.Equal(t, origEncKey, db.EncryptionKey)
		assert.Equal(t, origHMACKey, db.HMACKey)
		assert.Equal(t, origCBCIV, db.CBCIV)
		assert.Equal(t, origHMAC, db.HMAC)
	})

	t.Run("WritePWSafeFile empty path returns error without mutating db", func(t *testing.T) {
		db := NewV3("EmptyPathDB", "password")
		origLastSave := time.Now().Add(-time.Hour)
		db.Header.LastSave = origLastSave
		db.LastMod = time.Now()
		origEncKey := db.EncryptionKey

		err := WritePWSafeFile(db, "")
		require.Error(t, err)
		assert.Equal(t, origLastSave, db.Header.LastSave)
		assert.Equal(t, origEncKey, db.EncryptionKey)
		assert.True(t, db.NeedsSave())
	})

	t.Run("WritePWSafeFile I/O error preserves db state and LastSavePath", func(t *testing.T) {
		db := NewV3("IOErrDB", "password")
		origLastSave := time.Now().Add(-time.Hour)
		db.Header.LastSave = origLastSave
		db.LastMod = time.Now()
		db.LastSavePath = "/original/path.psafe3"
		origVersion := db.Header.Version
		origEncKey := db.EncryptionKey
		origHMACKey := db.HMACKey
		origCBCIV := db.CBCIV
		origHMAC := db.HMAC

		badPath := filepath.Join(t.TempDir(), "nonexistent-dir", "db.psafe3")
		err := WritePWSafeFile(db, badPath)
		require.Error(t, err)
		assert.Equal(t, "/original/path.psafe3", db.LastSavePath)
		assert.Equal(t, origLastSave, db.Header.LastSave)
		assert.Equal(t, origVersion, db.Header.Version)
		assert.Equal(t, origEncKey, db.EncryptionKey)
		assert.Equal(t, origHMACKey, db.HMACKey)
		assert.Equal(t, origCBCIV, db.CBCIV)
		assert.Equal(t, origHMAC, db.HMAC)
		assert.True(t, db.NeedsSave())
	})

	t.Run("WritePWSafeFile uses 0600 permissions and leaves no temp files", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "secure.psafe3")
		db := NewV3("SecureDB", "password")
		db.SetRecord(Record{Title: "Entry", Password: "secret"})

		require.NoError(t, WritePWSafeFile(db, path))
		// Overwrite existing file to verify atomic replacement as well
		db.SetRecord(Record{Title: "Entry2", Password: "secret2"})
		require.NoError(t, WritePWSafeFile(db, path))

		if runtime.GOOS != "windows" && runtime.GOOS != "js" {
			info, err := os.Stat(path)
			require.NoError(t, err)
			assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
		}

		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, entries, 1)
		assert.Equal(t, "secure.psafe3", entries[0].Name())
	})

	t.Run("WritePWSafeFile nil database returns error", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "nil.psafe3")
		err := WritePWSafeFile(nil, path)
		require.Error(t, err)
		_, statErr := os.Stat(path)
		assert.True(t, errors.Is(statErr, os.ErrNotExist))
	})

	t.Run("WritePWSafeFile replaces symlink atomically without modifying target", func(t *testing.T) {
		if runtime.GOOS == "windows" || runtime.GOOS == "js" {
			t.Skip("symlink test skipped on windows/js")
		}

		targetDir := t.TempDir()
		linkDir := t.TempDir()
		targetPath := filepath.Join(targetDir, "target.psafe3")
		linkPath := filepath.Join(linkDir, "vault-link.psafe3")

		require.NoError(t, os.WriteFile(targetPath, []byte("untouched-target"), 0600))
		require.NoError(t, os.Symlink(targetPath, linkPath))

		db := NewV3("ReplaceSymlinkDB", "password")
		db.SetRecord(Record{Title: "Entry", Password: "secret"})
		require.NoError(t, WritePWSafeFile(db, linkPath))
		assert.Equal(t, linkPath, db.LastSavePath)

		info, err := os.Lstat(linkPath)
		require.NoError(t, err)
		assert.Zero(t, info.Mode()&os.ModeSymlink, "atomic rename should replace symlink with regular file")
		assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

		targetBytes, err := os.ReadFile(targetPath)
		require.NoError(t, err)
		assert.Equal(t, []byte("untouched-target"), targetBytes)

		reloaded, err := OpenPWSafeFile(linkPath, "password")
		require.NoError(t, err)
		_, ok := reloaded.RecordByTitle("Entry")
		assert.True(t, ok)
	})

	t.Run("staged secrets are cleared without affecting committed db keys", func(t *testing.T) {
		db := NewV3("SecretZeroDB", "password")
		db.SetRecord(Record{Title: "Entry", Password: "secret"})

		staged, err := db.encryptStaged()
		require.NoError(t, err)
		expectedEncKey := staged.encryptionKey
		expectedHMACKey := staged.hmacKey
		expectedCBCIV := staged.cbcIV
		expectedHMAC := staged.hmac

		db.commitEncrypted(staged)
		staged.clearSecrets()

		assert.Equal(t, [32]byte{}, staged.encryptionKey)
		assert.Equal(t, [32]byte{}, staged.hmacKey)
		assert.Equal(t, [16]byte{}, staged.cbcIV)
		assert.Equal(t, [32]byte{}, staged.hmac)

		assert.Equal(t, expectedEncKey, db.EncryptionKey)
		assert.Equal(t, expectedHMACKey, db.HMACKey)
		assert.Equal(t, expectedCBCIV, db.CBCIV)
		assert.Equal(t, expectedHMAC, db.HMAC)

		// Full Encrypt + Decrypt round-trip keeps committed keys populated on db
		var buf bytes.Buffer
		require.NoError(t, db.Encrypt(&buf))
		assert.NotEqual(t, [32]byte{}, db.EncryptionKey)
		assert.NotEqual(t, [32]byte{}, db.HMACKey)

		reloaded := &V3{}
		_, err = reloaded.Decrypt(&buf, "password")
		require.NoError(t, err)
		assert.Equal(t, db.EncryptionKey, reloaded.EncryptionKey)
		assert.Equal(t, db.HMACKey, reloaded.HMACKey)
		assert.Equal(t, db.StretchedKey, reloaded.StretchedKey)
	})
}

func TestEncrypt_RejectsUninitializedDB(t *testing.T) {
	t.Run("Nil database", func(t *testing.T) {
		var db *V3
		var buf bytes.Buffer
		err := db.Encrypt(&buf)
		require.Error(t, err)
		assert.Equal(t, 0, buf.Len())
	})

	t.Run("Zero-value database", func(t *testing.T) {
		db := &V3{}
		var buf bytes.Buffer
		err := db.Encrypt(&buf)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not initialized")
		assert.Equal(t, 0, buf.Len())
		assert.True(t, db.Header.LastSave.IsZero())
	})

	t.Run("Zero iterations with non-zero StretchedKey", func(t *testing.T) {
		db := NewV3("ZeroIter", "password")
		db.Iter = 0
		var buf bytes.Buffer
		err := db.Encrypt(&buf)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not initialized")
		assert.Equal(t, 0, buf.Len())
	})

	t.Run("Zero StretchedKey with non-zero iterations", func(t *testing.T) {
		db := NewV3("ZeroKey", "password")
		db.StretchedKey = [32]byte{}
		var buf bytes.Buffer
		err := db.Encrypt(&buf)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not initialized")
		assert.Equal(t, 0, buf.Len())
	})

	t.Run("Iterations exceeding MaxDecryptIterations", func(t *testing.T) {
		db := NewV3("TooManyIter", "password")
		db.Iter = MaxDecryptIterations + 1
		var buf bytes.Buffer
		err := db.Encrypt(&buf)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid iteration count")
		assert.Equal(t, 0, buf.Len())
	})
}

func TestMarshal_PreSizedBuffersExactCapacity(t *testing.T) {
	now := time.Now().Truncate(time.Second)

	h := newHeader("FullHeader")
	h.Description = "Description text"
	h.Preferences = "prefs"
	h.Tree = "0101"
	h.LastSave = now
	h.LastSaveBy = []byte("gopwsafe")
	h.LastSaveUser = []byte("alice")
	h.LastSaveHost = []byte("host")
	h.Filters = "filters"
	h.RecentyUsed = "recent"
	h.PasswordPolicy = "policy"
	h.EmptyGroups = []string{"Empty1", "", "Empty2"}
	h.UnknownFields = []UnknownField{
		{Type: 0xdf, Data: nil},
		{Type: 0xfe, Data: []byte("opaque-header-data")},
	}

	hBytes, hHMAC, err := h.marshal()
	require.NoError(t, err)
	assert.Equal(t, len(hBytes), cap(hBytes), "header marshal buffer must not reallocate")
	assert.Equal(t, len(hHMAC), cap(hHMAC), "header HMAC buffer must not reallocate")

	r := Record{
		AccessTime:             now,
		Autotype:               `\u\t\p\n`,
		CreateTime:             now,
		DoubleClickAction:      [2]byte{0x01, 0x02},
		Email:                  "alice@example.com",
		Group:                  "Work",
		ModTime:                now,
		Notes:                  "Secret notes spanning multiple blocks 0123456789abcdef",
		OwnSymbolsForPassword:  "!@#$%",
		Password:               "super-secret-password",
		PasswordExpiry:         now.Add(24 * time.Hour),
		PasswordExpiryInterval: 90,
		PasswordHistory:        "10a00",
		PasswordModTime:        "1234",
		PasswordPolicy:         "policy",
		PasswordPolicyName:     "default",
		ProtectedEntry:         1,
		RunCommand:             "echo hi",
		ShiftDoubleClickAction: [2]byte{0x03, 0x04},
		Title:                  "FullRecord",
		UnknownFields: []UnknownField{
			{Type: 0xdf, Data: []byte{}},
			{Type: 0x1b, Data: []byte("TOTPSECRET")},
		},
		Username: "alice",
		URL:      "https://example.com",
		UUID:     [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
	}

	rBytes, rHMAC, err := r.marshal()
	require.NoError(t, err)
	assert.Equal(t, len(rBytes), cap(rBytes), "record marshal buffer must not reallocate")
	assert.Equal(t, len(rHMAC), cap(rHMAC), "record HMAC buffer must not reallocate")

	db := NewV3("PreSizeDB", "password")
	db.SetRecord(r)
	db.SetRecord(Record{Title: "Second", Password: "pw2"})

	allRecBytes, allHMACBytes, err := db.marshalRecords()
	require.NoError(t, err)
	assert.Equal(t, len(allRecBytes), cap(allRecBytes), "marshalRecords buffer must not reallocate")
	assert.Equal(t, len(allHMACBytes), cap(allHMACBytes), "marshalRecords HMAC buffer must not reallocate")
}
