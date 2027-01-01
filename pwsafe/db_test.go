package pwsafe

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

/* The test databases simple.dat and three.dat were made using Loxodo (https://github.com/sommer/loxodo)
Some other test dbs can be found at https://github.com/ronys/pypwsafe/tree/master/test_safes
these all have the password 'bogus12345'
*/

func TestKeys(t *testing.T) {
	var db V3
	db.Iter = 2048
	db.Salt = [32]byte{224, 70, 145, 8, 59, 173, 47, 241, 203, 157, 83, 209, 22, 55, 151, 157, 96, 234, 194, 167, 175, 251, 199, 145, 7, 219, 203, 168, 6, 166, 238, 241}
	expectedKey := [32]byte{243, 201, 143, 194, 139, 58, 186, 186, 133, 14, 238, 200, 139, 153, 45, 247, 215, 251, 24, 49, 28, 170, 157, 181, 21, 174, 129, 231, 234, 62, 51, 203}

	// tests the stretchedKey
	db.calculateStretchKey("password")
	assert.Equal(t, db.StretchedKey, expectedKey)

	keyBuf := &bytes.Buffer{}
	assert.NoError(t, db.refreshEncryptedKeys(keyBuf))
	createdEncryptionKey := db.EncryptionKey
	createdHMACKey := db.HMACKey

	// extract the keys from the encrypted bytes and compare to the original
	db.extractKeys(keyBuf.Bytes())
	assert.Equal(t, createdEncryptionKey, db.EncryptionKey)
	assert.Equal(t, createdHMACKey, db.HMACKey)
}

func TestInvalidFile(t *testing.T) {
	_, err := OpenPWSafeFile("./db.go", "password")
	assert.Equal(t, err, errors.New("file is not a valid Password Safe v3 file"))
	_, err = OpenPWSafeFile("./notafile", "password")
	assert.NotNil(t, err)
}

func TestSetRecordTimes(t *testing.T) {
	db := NewV3("test", "password")
	record := Record{Title: "Test Record", Password: "password"}

	// Test new record
	uuidBytes := db.SetRecord(record)
	savedRecord, ok := db.Records[uuidBytes]
	assert.True(t, ok)
	assert.False(t, savedRecord.CreateTime.IsZero())
	assert.False(t, savedRecord.ModTime.IsZero())
	assert.False(t, db.LastMod.IsZero())

	// Capture times
	createTime := savedRecord.CreateTime
	modTime := savedRecord.ModTime
	dbLastMod := db.LastMod

	// Sleep to ensure time difference
	time.Sleep(1 * time.Second)

	// Test update record
	record.UUID = uuidBytes
	record.Password = "newpassword"
	db.SetRecord(record)
	updatedRecord, ok := db.Records[uuidBytes]
	assert.True(t, ok)
	assert.Equal(t, createTime, updatedRecord.CreateTime)
	assert.True(t, updatedRecord.ModTime.After(modTime))
	assert.True(t, db.LastMod.After(dbLastMod))
}

func TestSetRecordSameTitleDifferentUUID(t *testing.T) {
	db := NewV3("test", "password")

	db.SetRecord(Record{Title: "Google", Username: "user1", Password: "pass1"})
	db.SetRecord(Record{Title: "Google", Username: "user2", Password: "pass2"})

	assert.Equal(t, 2, len(db.Records), "both same-titled records should be kept as distinct entries")

	usernames := make([]string, 0, 2)
	for _, record := range db.Records {
		usernames = append(usernames, record.Username)
	}
	assert.ElementsMatch(t, []string{"user1", "user2"}, usernames)
}

func TestDeleteRecordByUUID(t *testing.T) {
	db := NewV3("test", "password")

	db.SetRecord(Record{Title: "Google", Username: "user1", Password: "pass1"})
	db.SetRecord(Record{Title: "Google", Username: "user2", Password: "pass2"})
	assert.Equal(t, 2, len(db.Records))

	var target Record
	for _, record := range db.Records {
		if record.Username == "user2" {
			target = record
		}
	}

	db.DeleteRecord(target.UUID)
	assert.Equal(t, 1, len(db.Records))

	remaining, ok := db.RecordByTitle("Google")
	assert.True(t, ok)
	assert.NotEqual(t, target.UUID, remaining.UUID)
}

func TestRecordSliceIsolation(t *testing.T) {
	db := NewV3("IsolationDB", "password")
	origData := []byte("TOTPSECRET")
	origFields := []UnknownField{{Type: 0x1b, Data: origData}}

	id := db.SetRecord(Record{
		Title:         "Entry",
		Password:      "pass",
		UnknownFields: origFields,
	})

	// Mutating caller slices after SetRecord must not affect stored record
	origData[0] = 'X'
	origFields[0].Type = 0xfe
	assert.Equal(t, []UnknownField{{Type: 0x1b, Data: []byte("TOTPSECRET")}}, db.Records[id].UnknownFields)

	// Mutating a record returned by RecordByTitle must not affect stored record
	// and must still be detected as a change by SetRecord.
	prevTime := time.Now().Add(-time.Second)
	db.Header.LastSave = prevTime
	db.LastMod = prevTime
	assert.False(t, db.NeedsSave())

	rec, ok := db.RecordByTitle("Entry")
	assert.True(t, ok)
	rec.UnknownFields[0].Data[0] = 'Z'
	assert.Equal(t, []byte("TOTPSECRET"), db.Records[id].UnknownFields[0].Data)

	db.SetRecord(rec)
	assert.Equal(t, []byte("ZOTPSECRET"), db.Records[id].UnknownFields[0].Data)
	assert.True(t, db.NeedsSave())

	// Clone must deep-copy UnknownFields
	cloned := rec.Clone()
	cloned.UnknownFields[0].Data[0] = 'Q'
	assert.Equal(t, []byte("ZOTPSECRET"), rec.UnknownFields[0].Data)
}
