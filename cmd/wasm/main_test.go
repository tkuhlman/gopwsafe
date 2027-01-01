//go:build js && wasm

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"syscall/js"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tkuhlman/gopwsafe/pwsafe"
)

func TestUpdateRecord_PreservesUnknownFieldsAndOwnSymbols(t *testing.T) {
	origDB := db
	t.Cleanup(func() { db = origDB })

	db = pwsafe.NewV3("WasmTestDB", "password")
	unknown := []pwsafe.UnknownField{
		{Type: 0x1b, Data: []byte("TOTPSECRET")},
		{Type: 0xdf, Data: []byte{}},
	}
	recID := db.SetRecord(pwsafe.Record{
		Title:                 "Initial",
		Username:              "alice",
		Password:              "secret1",
		Notes:                 "old notes",
		OwnSymbolsForPassword: "!@#$%",
		UnknownFields:         unknown,
	})
	recIDHex := fmt.Sprintf("%x", recID)

	// getRecord must omit UnknownFields from JSON
	recJSON, ok := getRecord(js.Undefined(), []js.Value{js.ValueOf(recIDHex)}).(string)
	require.True(t, ok)
	assert.NotContains(t, recJSON, "UnknownFields")
	assert.NotContains(t, recJSON, "TOTPSECRET")

	// Update record via WASM entrypoint (same UUID)
	dto := RecordDTO{
		Title:    "Updated",
		Username: "bob",
		Password: "secret2",
		Notes:    "new notes",
		UUID:     recID,
	}
	dtoBytes, err := json.Marshal(dto)
	require.NoError(t, err)

	res := updateRecord(js.Undefined(), []js.Value{js.ValueOf(recIDHex), js.ValueOf(string(dtoBytes))})
	assert.Equal(t, `{"success":true}`, res)

	updated, exists := db.Records[recID]
	require.True(t, exists)
	assert.Equal(t, "Updated", updated.Title)
	assert.Equal(t, "bob", updated.Username)
	assert.Equal(t, "secret2", updated.Password)
	assert.Equal(t, "new notes", updated.Notes)
	assert.Equal(t, "!@#$%", updated.OwnSymbolsForPassword)
	assert.Equal(t, unknown, updated.UnknownFields)

	// Update record with a new UUID; UnknownFields, OwnSymbolsForPassword, and CreateTime must move to the new record
	origCreateTime := db.Records[recID].CreateTime
	newID := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	dto.UUID = newID
	dto.Title = "Moved"
	dtoBytes, err = json.Marshal(dto)
	require.NoError(t, err)

	res = updateRecord(js.Undefined(), []js.Value{js.ValueOf(recIDHex), js.ValueOf(string(dtoBytes))})
	assert.Equal(t, `{"success":true}`, res)

	_, oldExists := db.Records[recID]
	assert.False(t, oldExists)
	moved, newExists := db.Records[newID]
	require.True(t, newExists)
	assert.Equal(t, "Moved", moved.Title)
	assert.Equal(t, "!@#$%", moved.OwnSymbolsForPassword)
	assert.Equal(t, unknown, moved.UnknownFields)
	assert.True(t, origCreateTime.Equal(moved.CreateTime))

	// Update record with zero UUID must keep oldUUID rather than creating a random UUID
	newIDHex := fmt.Sprintf("%x", newID)
	zeroDTO := RecordDTO{
		Title:    "ZeroUUIDUpdate",
		Username: "carol",
		Password: "secret3",
	}
	zeroDTOBytes, err := json.Marshal(zeroDTO)
	require.NoError(t, err)

	res = updateRecord(js.Undefined(), []js.Value{js.ValueOf(newIDHex), js.ValueOf(string(zeroDTOBytes))})
	assert.Equal(t, `{"success":true}`, res)
	assert.Len(t, db.Records, 1)
	kept, exists := db.Records[newID]
	require.True(t, exists)
	assert.Equal(t, "ZeroUUIDUpdate", kept.Title)
	assert.Equal(t, "!@#$%", kept.OwnSymbolsForPassword)
	assert.Equal(t, unknown, kept.UnknownFields)

	// Moving a record onto another existing record's UUID must be rejected
	otherID := db.SetRecord(pwsafe.Record{
		Title:         "OtherEntry",
		Password:      "otherpass",
		UnknownFields: []pwsafe.UnknownField{{Type: 0xe0, Data: []byte("OTHER")}},
	})
	collideDTO := RecordDTO{
		Title:    "Collision",
		Password: "secret4",
		UUID:     otherID,
	}
	collideBytes, err := json.Marshal(collideDTO)
	require.NoError(t, err)

	res = updateRecord(js.Undefined(), []js.Value{js.ValueOf(newIDHex), js.ValueOf(string(collideBytes))})
	assert.Equal(t, `{"error":"target uuid already exists"}`, res)
	assert.Equal(t, "ZeroUUIDUpdate", db.Records[newID].Title)
	assert.Equal(t, "OtherEntry", db.Records[otherID].Title)
	assert.Equal(t, []pwsafe.UnknownField{{Type: 0xe0, Data: []byte("OTHER")}}, db.Records[otherID].UnknownFields)

	// Verify DB still encrypts and decrypts cleanly with preserved fields
	var buf bytes.Buffer
	require.NoError(t, db.Encrypt(&buf))
	reloaded := &pwsafe.V3{}
	_, err = reloaded.Decrypt(&buf, "password")
	require.NoError(t, err)
	assert.Equal(t, unknown, reloaded.Records[newID].UnknownFields)
	assert.Equal(t, "!@#$%", reloaded.Records[newID].OwnSymbolsForPassword)
}
