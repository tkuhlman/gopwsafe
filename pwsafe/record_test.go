package pwsafe

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRecord_PasswordExpiryInterval(t *testing.T) {
	t.Run("Valid Interval", func(t *testing.T) {
		r := &Record{}
		// 90 days
		data := make([]byte, 4)
		binary.LittleEndian.PutUint32(data, 90)

		err := r.setField(recordPasswordExpiryInterval, data)
		assert.NoError(t, err)
		assert.Equal(t, uint32(90), r.PasswordExpiryInterval)

		// Marshal
		marshaled, _, err := r.marshal()
		assert.NoError(t, err)
		assert.Contains(t, string(marshaled), string(data), "Marshaled data should contain interval")
	})

	t.Run("Invalid Interval - Too Logical Large", func(t *testing.T) {
		r := &Record{}
		// 4000 days (Max is 3650)
		data := make([]byte, 4)
		binary.LittleEndian.PutUint32(data, 4000)

		err := r.setField(recordPasswordExpiryInterval, data)
		assert.NoError(t, err)
		assert.Equal(t, uint32(0), r.PasswordExpiryInterval, "Should default to 0 if > 3650")
	})

	t.Run("Marshal Invalid Interval", func(t *testing.T) {
		r := &Record{}
		r.Title = "Test"
		r.Password = "Test"
		r.PasswordExpiryInterval = 5000 // Manually set invalid value

		_, _, err := r.marshal()
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "exceeds maximum")
	})
}

func TestRecord_OwnSymbolsForPassword(t *testing.T) {
	t.Run("Set and Get OwnSymbolsForPassword", func(t *testing.T) {
		r := &Record{}
		symbols := "!@#$%^&*()"

		err := r.setField(recordOwnSymbolsForPassword, []byte(symbols))
		assert.NoError(t, err)
		assert.Equal(t, symbols, r.OwnSymbolsForPassword)
	})

	t.Run("Marshal and Unmarshal OwnSymbolsForPassword", func(t *testing.T) {
		r1 := &Record{
			Title:                 "Test Entry",
			Username:              "testuser",
			Password:              "testpass",
			OwnSymbolsForPassword: "!@#$%^&*()-_=+[]{}",
		}

		// Marshal the record
		marshaled, _, err := r1.marshal()
		assert.NoError(t, err)
		assert.NotNil(t, marshaled)

		// Verify the field is in the marshaled data
		// The marshaled data should contain our symbols
		assert.Contains(t, string(marshaled), r1.OwnSymbolsForPassword)
	})

	t.Run("Empty OwnSymbolsForPassword", func(t *testing.T) {
		r := &Record{
			Title:                 "Test Entry",
			Username:              "testuser",
			Password:              "testpass",
			OwnSymbolsForPassword: "",
		}

		// Marshal should work with empty string
		marshaled, _, err := r.marshal()
		assert.NoError(t, err)
		assert.NotNil(t, marshaled)
	})

	t.Run("Record Equality with OwnSymbolsForPassword", func(t *testing.T) {
		r1 := &Record{
			Title:                 "Test",
			OwnSymbolsForPassword: "!@#$",
		}
		r2 := &Record{
			Title:                 "Test",
			OwnSymbolsForPassword: "!@#$",
		}
		r3 := &Record{
			Title:                 "Test",
			OwnSymbolsForPassword: "different",
		}

		// r1 and r2 should be equal
		equal, err := r1.Equal(*r2, true)
		assert.NoError(t, err)
		assert.True(t, equal)

		// r1 and r3 should not be equal
		equal, err = r1.Equal(*r3, true)
		assert.False(t, equal)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "OwnSymbolsForPassword")
	})

	t.Run("UTF-8 Symbols", func(t *testing.T) {
		r := &Record{}
		symbols := "§±¿×÷"

		err := r.setField(recordOwnSymbolsForPassword, []byte(symbols))
		assert.NoError(t, err)
		assert.Equal(t, symbols, r.OwnSymbolsForPassword)
	})
}

func TestRecord_UnknownFields(t *testing.T) {
	// Include various sizes: 0 bytes, 1 byte, 11 bytes (exact block), 12 bytes (crosses block), repeated types, binary data.
	unknownFields := []UnknownField{
		{Type: 0x1b, Data: []byte("JBSWY3DPEHPK3PXP")}, // e.g. Two-Factor Key (0x1b)
		{Type: 0xdf, Data: []byte{}},                   // zero-length unknown field
		{Type: 0xe0, Data: []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06}},
		{Type: 0xe0, Data: []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b}},
	}

	r1 := &Record{
		Title:         "WithUnknown",
		Username:      "user",
		Password:      "secret",
		UnknownFields: unknownFields,
	}

	marshaled, hmacBytes, err := r1.marshal()
	require.NoError(t, err)

	r2 := &Record{}
	_, err = unmarshalRecord(marshaled, r2)
	require.NoError(t, err)

	assert.Equal(t, unknownFields, r2.UnknownFields)

	var scannedHMAC []byte
	_, err = scanFields(marshaled, recordEndOfEntry, func(_ byte, fieldData []byte) error {
		scannedHMAC = append(scannedHMAC, fieldData...)
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, hmacBytes, scannedHMAC)

	equal, err := r1.Equal(*r2, true)
	assert.NoError(t, err)
	assert.True(t, equal)

	// Mutating the entire original input slice must not affect r2
	for i := range marshaled {
		marshaled[i] ^= 0xff
	}
	assert.Equal(t, unknownFields, r2.UnknownFields)

	// Equal must detect differences in UnknownFields without leaking secret data
	r3 := r2.Clone()
	r3.UnknownFields = []UnknownField{{Type: 0x1b, Data: []byte("DIFFERENT_SECRET")}}
	equal, err = r1.Equal(r3, true)
	assert.False(t, equal)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "UnknownFields")
	assert.NotContains(t, err.Error(), "JBSWY3DPEHPK3PXP")
	assert.NotContains(t, err.Error(), "DIFFERENT_SECRET")
}

func TestRecord_UnknownFieldsEdgeCases(t *testing.T) {
	r1 := &Record{
		Title:    "EdgeCases",
		Password: "secret",
		UnknownFields: []UnknownField{
			{Type: 0xdf, Data: nil},
			{Type: 0xe0, Data: []byte("first")},
			{Type: 0xe1, Data: []byte("second")},
		},
	}

	marshaled, _, err := r1.marshal()
	require.NoError(t, err)

	r2 := &Record{}
	_, err = unmarshalRecord(marshaled, r2)
	require.NoError(t, err)

	equal, err := r1.Equal(*r2, true)
	require.NoError(t, err)
	assert.True(t, equal)

	// Ordering differences must be detected
	rReordered := r2.Clone()
	rReordered.UnknownFields = []UnknownField{
		{Type: 0xdf, Data: nil},
		{Type: 0xe1, Data: []byte("second")},
		{Type: 0xe0, Data: []byte("first")},
	}
	equal, err = r1.Equal(rReordered, true)
	assert.False(t, equal)
	assert.Error(t, err)

	// JSON marshaling must omit UnknownFields
	jsonBytes, err := json.Marshal(r1)
	require.NoError(t, err)
	assert.NotContains(t, string(jsonBytes), "UnknownFields")
	assert.NotContains(t, string(jsonBytes), "first")
}

func TestRecord_MarshalInvalidUnknownFields(t *testing.T) {
	t.Run("Reject end-of-entry type", func(t *testing.T) {
		r := &Record{
			Title:         "BadEnd",
			Password:      "secret",
			UnknownFields: []UnknownField{{Type: recordEndOfEntry, Data: []byte("bad")}},
		}
		_, _, err := r.marshal()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "end-of-entry")
	})

	t.Run("Reject known field type", func(t *testing.T) {
		r := &Record{
			Title:         "BadKnown",
			Password:      "secret",
			UnknownFields: []UnknownField{{Type: recordPassword, Data: []byte("override")}},
		}
		_, _, err := r.marshal()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "known field type")
	})
}

func TestUnmarshalRecord_TruncatedAndInvalidLength(t *testing.T) {
	t.Run("Empty byte slice", func(t *testing.T) {
		r := &Record{}
		_, err := unmarshalRecord([]byte{}, r)
		require.Error(t, err)
		assert.Equal(t, "no END field found when UnMarshaling", err.Error())
	})

	t.Run("Too short for field header", func(t *testing.T) {
		r := &Record{}
		_, err := unmarshalRecord([]byte{0x01, 0x02, 0x03}, r)
		require.Error(t, err)
		assert.Equal(t, "no END field found when UnMarshaling", err.Error())
	})

	t.Run("Missing END field", func(t *testing.T) {
		titleField := buildHeaderField(recordTitle, []byte("NoEnd"))
		r := &Record{}
		_, err := unmarshalRecord(titleField, r)
		require.Error(t, err)
		assert.Equal(t, "no END field found when UnMarshaling", err.Error())
	})

	t.Run("Overflow field length", func(t *testing.T) {
		var buf bytes.Buffer
		lenBytes := make([]byte, 4)
		binary.LittleEndian.PutUint32(lenBytes, 0xffffffff)
		buf.Write(lenBytes)
		buf.WriteByte(recordTitle)
		buf.Write([]byte{0x01, 0x02, 0x03})

		r := &Record{}
		_, err := unmarshalRecord(buf.Bytes(), r)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid field length")
	})

	t.Run("Non-block-aligned END field", func(t *testing.T) {
		raw := []byte{0x00, 0x00, 0x00, 0x00, recordEndOfEntry}
		r := &Record{}
		size, err := unmarshalRecord(raw, r)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid field padding at offset 0")
		assert.LessOrEqual(t, size, len(raw))
	})

	t.Run("Non-zero length END field", func(t *testing.T) {
		raw := append(
			buildHeaderField(recordTitle, []byte("Title")),
			buildHeaderField(recordEndOfEntry, []byte("extra"))...,
		)
		r := &Record{}
		_, err := unmarshalRecord(raw, r)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid END field length")
	})
}

func TestRecord_EqualDoesNotLeakSecrets(t *testing.T) {
	base := Record{
		Title:                 "SecretEntry",
		Password:              "SUPER_SECRET_PASSWORD_1",
		Notes:                 "PRIVATE_NOTES_1",
		PasswordHistory:       "OLD_PASSWORD_1",
		OwnSymbolsForPassword: "SECRET_SYMBOLS_1",
	}

	cases := []struct {
		name   string
		mutate func(*Record)
		secret string
		other  string
	}{
		{
			name:   "Password",
			mutate: func(r *Record) { r.Password = "SUPER_SECRET_PASSWORD_2" },
			secret: "SUPER_SECRET_PASSWORD_1",
			other:  "SUPER_SECRET_PASSWORD_2",
		},
		{
			name:   "Notes",
			mutate: func(r *Record) { r.Notes = "PRIVATE_NOTES_2" },
			secret: "PRIVATE_NOTES_1",
			other:  "PRIVATE_NOTES_2",
		},
		{
			name:   "PasswordHistory",
			mutate: func(r *Record) { r.PasswordHistory = "OLD_PASSWORD_2" },
			secret: "OLD_PASSWORD_1",
			other:  "OLD_PASSWORD_2",
		},
		{
			name:   "OwnSymbolsForPassword",
			mutate: func(r *Record) { r.OwnSymbolsForPassword = "SECRET_SYMBOLS_2" },
			secret: "SECRET_SYMBOLS_1",
			other:  "SECRET_SYMBOLS_2",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			other := base
			tc.mutate(&other)
			equal, err := base.Equal(other, true)
			assert.False(t, equal)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.name)
			assert.NotContains(t, err.Error(), tc.secret)
			assert.NotContains(t, err.Error(), tc.other)
		})
	}
}

func TestRecord_InvalidTimestampLengths(t *testing.T) {
	timestampFields := []byte{
		recordCreateTime,
		recordAccessTime,
		recordPasswordExpiry,
		recordModTime,
	}
	for _, fieldID := range timestampFields {
		for _, data := range [][]byte{{}, {0x01, 0x02, 0x03}, {0x01, 0x02, 0x03, 0x04, 0x05}} {
			r := &Record{}
			err := r.setField(fieldID, data)
			require.Error(t, err, "field 0x%02x with len %d should fail", fieldID, len(data))
			assert.Contains(t, err.Error(), "invalid length")
		}
	}
}

func TestRecord_IsKnownFieldMatchesSetField(t *testing.T) {
	assert.True(t, isKnownRecordField(recordEndOfEntry))
	for id := 0; id <= 0xff; id++ {
		fieldType := byte(id)
		if fieldType == recordEndOfEntry {
			continue
		}
		r := &Record{}
		_ = r.setField(fieldType, []byte{0x01})
		if isKnownRecordField(fieldType) {
			assert.Empty(t, r.UnknownFields, "known record field 0x%02x was stored in UnknownFields", fieldType)
		} else {
			assert.Len(t, r.UnknownFields, 1, "unknown record field 0x%02x was not stored in UnknownFields", fieldType)
		}
	}
}
