package pwsafe

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/twofish"
)

// buildHeaderField is a helper to construct a single padded header field.
// A field consists of:
// - 4 bytes: length of data (L) (little-endian)
// - 1 byte: field type (T)
// - L bytes: data
// - Padding to make the total entry a multiple of twofish.BlockSize (16 bytes)
func buildHeaderField(fieldType byte, data []byte) []byte {
	dataLength := len(data)

	fieldBuf := new(bytes.Buffer)

	// Write length (4 bytes, little-endian)
	lenBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(lenBytes, uint32(dataLength))
	fieldBuf.Write(lenBytes)

	// Write type (1 byte)
	fieldBuf.WriteByte(fieldType)

	// Write data
	fieldBuf.Write(data)

	// Calculate and append padding
	// The total length considered for padding is (length_bytes + type_byte + data_bytes)
	totalLengthSoFar := 4 + 1 + dataLength
	padding := 0
	if totalLengthSoFar%twofish.BlockSize != 0 {
		padding = twofish.BlockSize - (totalLengthSoFar % twofish.BlockSize)
	}

	for i := 0; i < padding; i++ {
		fieldBuf.WriteByte(0x00) // Assuming padding byte is 0x00
	}

	return fieldBuf.Bytes()
}

func TestUnmarshalHeader_MissingEndField(t *testing.T) {
	// Field 1: Version (type 0x00, data {0x0E, 0x03})
	versionData := []byte{0x0E, 0x03}
	versionFieldBytes := buildHeaderField(0x00, versionData)

	// Field 2: Name (type 0x09, data "test")
	nameData := []byte("test")
	nameFieldBytes := buildHeaderField(0x09, nameData)

	// Concatenate fields - NO END field
	headerBytes := append(versionFieldBytes, nameFieldBytes...)

	// var h header // h is not used when only checking for error
	_, _, err := unmarshalHeader(headerBytes)

	assert.NotNil(t, err, "UnmarshalHeader should return an error for missing END field")
	// Based on header.go, the error for running out of data before END is found:
	assert.Equal(t, "no END field found when UnMarshaling", err.Error(), "Error message mismatch")
}

func TestUnmarshalHeader_UnknownFieldType(t *testing.T) {
	// Field 1: Version (type 0x00, data {0x0E, 0x03})
	versionData := []byte{0x0E, 0x03}
	versionFieldBytes := buildHeaderField(0x00, versionData)

	// Field 2: Unknown Field (type 0xFE, data {0x01})
	unknownFieldData := []byte{0x01}
	unknownFieldBytes := buildHeaderField(0xFE, unknownFieldData)

	// Field 3: Zero-length Unknown Field (type 0xDF, data empty)
	emptyUnknownFieldBytes := buildHeaderField(0xDF, nil)

	// Field 4: Repeated Unknown Field (type 0xFE, binary data spanning block boundary)
	repeatedUnknownData := []byte{0x00, 0xff, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0}
	repeatedUnknownFieldBytes := buildHeaderField(0xFE, repeatedUnknownData)

	// Field 5: END (type 0xFF, data nil)
	endFieldBytes := buildHeaderField(0xFF, nil)

	// Concatenate fields
	var headerBytes []byte
	headerBytes = append(headerBytes, versionFieldBytes...)
	headerBytes = append(headerBytes, unknownFieldBytes...)
	headerBytes = append(headerBytes, emptyUnknownFieldBytes...)
	headerBytes = append(headerBytes, repeatedUnknownFieldBytes...)
	headerBytes = append(headerBytes, endFieldBytes...)

	h, _, err := unmarshalHeader(headerBytes)
	require.NoError(t, err, "UnmarshalHeader should preserve unknown field types")

	expectedUnknown := []UnknownField{
		{Type: 0xFE, Data: []byte{0x01}},
		{Type: 0xDF, Data: []byte{}},
		{Type: 0xFE, Data: repeatedUnknownData},
	}
	assert.Equal(t, expectedUnknown, h.UnknownFields)

	expectedHMAC := append(append([]byte{}, versionData...), unknownFieldData...)
	expectedHMAC = append(expectedHMAC, repeatedUnknownData...)
	var scannedHMAC []byte
	_, err = scanFields(headerBytes, headerEndOfEntry, func(_ byte, fieldData []byte) error {
		scannedHMAC = append(scannedHMAC, fieldData...)
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, expectedHMAC, scannedHMAC)

	// Mutating the entire input slice must not affect h.UnknownFields
	for i := range headerBytes {
		headerBytes[i] ^= 0xff
	}
	assert.Equal(t, expectedUnknown, h.UnknownFields)

	// Marshal and unmarshal again to verify round-trip preservation
	marshaled, marshaledHMAC, err := h.marshal()
	require.NoError(t, err)
	h2, _, err := unmarshalHeader(marshaled)
	require.NoError(t, err)
	assert.Equal(t, expectedUnknown, h2.UnknownFields)

	var scannedHMAC2 []byte
	_, err = scanFields(marshaled, headerEndOfEntry, func(_ byte, fieldData []byte) error {
		scannedHMAC2 = append(scannedHMAC2, fieldData...)
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, marshaledHMAC, scannedHMAC2)

	equal, err := h.Equal(h2)
	assert.NoError(t, err)
	assert.True(t, equal)

	// Verify Equal detects differences in UnknownFields without leaking secret payload bytes
	hDiff := h2
	hDiff.UnknownFields = []UnknownField{{Type: 0xFE, Data: []byte("SECRET_HEADER_PAYLOAD")}}
	equal, err = h.Equal(hDiff)
	assert.False(t, equal)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "SECRET_HEADER_PAYLOAD")
}

func TestHeaderMarshal_InvalidUnknownFields(t *testing.T) {
	t.Run("Reject end-of-entry type", func(t *testing.T) {
		h := newHeader("Test")
		h.UnknownFields = []UnknownField{{Type: headerEndOfEntry, Data: []byte("bad")}}
		_, _, err := h.marshal()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "end-of-entry")
	})

	t.Run("Reject known field type", func(t *testing.T) {
		h := newHeader("Test")
		h.UnknownFields = []UnknownField{{Type: headerName, Data: []byte("overwrite")}}
		_, _, err := h.marshal()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "known field type")
	})
}

func TestHeader_UnknownFieldsEdgeCases(t *testing.T) {
	h := newHeader("EdgeCases")
	h.UnknownFields = []UnknownField{
		{Type: 0xdf, Data: nil},
		{Type: 0xe0, Data: []byte("first")},
		{Type: 0xe1, Data: []byte("second")},
	}

	marshaled, _, err := h.marshal()
	require.NoError(t, err)

	h2, _, err := unmarshalHeader(marshaled)
	require.NoError(t, err)

	equal, err := h.Equal(h2)
	require.NoError(t, err)
	assert.True(t, equal)

	// Ordering differences must be detected
	hReordered := h2
	hReordered.UnknownFields = []UnknownField{
		{Type: 0xdf, Data: nil},
		{Type: 0xe1, Data: []byte("second")},
		{Type: 0xe0, Data: []byte("first")},
	}
	equal, err = h.Equal(hReordered)
	assert.False(t, equal)
	assert.Error(t, err)
}

func TestUnmarshalHeader_OverflowFieldLength(t *testing.T) {
	var buf bytes.Buffer
	lenBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(lenBytes, 0xffffffff)
	buf.Write(lenBytes)
	buf.WriteByte(0x0a)
	buf.Write([]byte{0x01, 0x02, 0x03})

	_, _, err := unmarshalHeader(buf.Bytes())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid field length")
}

func TestUnmarshalHeader_FieldLengthExceedsData(t *testing.T) {
	// Field 1: Version (type 0x00, data {0x0E, 0x03})
	versionFieldBytes := buildHeaderField(0x00, []byte{0x0E, 0x03})

	// Field 2: Problematic field (e.g., Description type 0x0a)
	// Declare length as 255, but provide only 3 bytes of data.
	fieldTypeProblem := byte(0x0a) // DescriptionField
	declaredLength := uint32(255)
	actualData := []byte{0x01, 0x02, 0x03}

	malformedFieldHeader := new(bytes.Buffer)
	lenBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(lenBytes, declaredLength)
	malformedFieldHeader.Write(lenBytes)
	malformedFieldHeader.WriteByte(fieldTypeProblem)
	// DO NOT append padding here as UnmarshalHeader will try to read data first based on declaredLength

	headerBytes := append(versionFieldBytes, malformedFieldHeader.Bytes()...)
	headerBytes = append(headerBytes, actualData...) // Append only the short actual data

	// UnmarshalHeader will try to read `fieldStart+5 : fieldStart+fieldLength+5`.
	// If fieldLength is 255, this will be fieldStart+5 : fieldStart+255+5.
	// This is expected to panic due to out-of-bounds slice access.
	// UnmarshalHeader should now return an error instead of panicking
	_, _, err := unmarshalHeader(headerBytes)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid field length", "Error should indicate invalid field length")
}

func TestUnmarshalHeader_EmptyOrTooShortInput(t *testing.T) {
	t.Run("Empty byte slice", func(t *testing.T) {
		emptyData := []byte{}
		_, _, err := unmarshalHeader(emptyData)
		assert.NotNil(t, err, "Should return error with empty data slice")
		assert.Equal(t, "no END field found when UnMarshaling", err.Error())
	})

	t.Run("Too short for field header", func(t *testing.T) {
		shortData := []byte{0x01, 0x02, 0x03} // Only 3 bytes
		_, _, err := unmarshalHeader(shortData)
		assert.NotNil(t, err, "Should return error with data slice too short for a field header")
		assert.Equal(t, "no END field found when UnMarshaling", err.Error())
	})
}

func TestUnmarshalHeader_NonBlockAlignedEndField(t *testing.T) {
	// Valid 5-byte END marker without the trailing 11 bytes of block padding.
	raw := []byte{0x00, 0x00, 0x00, 0x00, headerEndOfEntry}
	_, hdrSize, err := unmarshalHeader(raw)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid field padding at offset 0")
	assert.LessOrEqual(t, hdrSize, len(raw))

	// Padding error on a later field must report that field's start offset (16), not the padded end offset (32).
	rawSecond := append(buildHeaderField(headerVersion, []byte{0x10, 0x03}), 0x00, 0x00, 0x00, 0x00, headerEndOfEntry)
	_, hdrSize, err = unmarshalHeader(rawSecond)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid field padding at offset 16")
	assert.LessOrEqual(t, hdrSize, len(rawSecond))
}

func TestUnmarshalHeader_NonZeroLengthEndField(t *testing.T) {
	raw := append(
		buildHeaderField(headerVersion, []byte{0x10, 0x03}),
		buildHeaderField(headerEndOfEntry, []byte("unexpected"))...,
	)
	_, _, err := unmarshalHeader(raw)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid END field length")
}

func TestHeader_InvalidLastSaveLength(t *testing.T) {
	for _, data := range [][]byte{{}, {0x01, 0x02, 0x03}, {0x01, 0x02, 0x03, 0x04, 0x05}} {
		h := &header{}
		err := h.setField(headerLastSave, data)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid length for LastSave")
	}
}

func TestHeader_LastSaveSlicesIsolatedAndClone(t *testing.T) {
	var raw []byte
	raw = append(raw, buildHeaderField(headerVersion, []byte{0x10, 0x03})...)
	raw = append(raw, buildHeaderField(headerLastSaveBy, []byte("gopwsafe"))...)
	raw = append(raw, buildHeaderField(headerLastSaveUser, []byte("alice"))...)
	raw = append(raw, buildHeaderField(headerLastSaveHost, []byte("workstation"))...)
	raw = append(raw, buildHeaderField(headerEmptyGroups, []byte("Empty1"))...)
	raw = append(raw, buildHeaderField(0xfe, []byte("opaque"))...)
	raw = append(raw, buildHeaderField(headerEndOfEntry, nil)...)

	h, _, err := unmarshalHeader(raw)
	require.NoError(t, err)

	// Mutating the original unmarshaled buffer must not affect LastSave* or UnknownFields
	for i := range raw {
		raw[i] ^= 0xff
	}
	assert.Equal(t, []byte("gopwsafe"), h.LastSaveBy)
	assert.Equal(t, []byte("alice"), h.LastSaveUser)
	assert.Equal(t, []byte("workstation"), h.LastSaveHost)
	assert.Equal(t, []UnknownField{{Type: 0xfe, Data: []byte("opaque")}}, h.UnknownFields)

	// Clone must deep-copy all slice fields
	cloned := h.Clone()
	cloned.LastSaveBy[0] = 'X'
	cloned.LastSaveUser[0] = 'X'
	cloned.LastSaveHost[0] = 'X'
	cloned.EmptyGroups[0] = "Mutated"
	cloned.UnknownFields[0].Data[0] = 'X'

	assert.Equal(t, []byte("gopwsafe"), h.LastSaveBy)
	assert.Equal(t, []byte("alice"), h.LastSaveUser)
	assert.Equal(t, []byte("workstation"), h.LastSaveHost)
	assert.Equal(t, []string{"Empty1"}, h.EmptyGroups)
	assert.Equal(t, []byte("opaque"), h.UnknownFields[0].Data)
}

func TestHeader_IsKnownFieldMatchesSetField(t *testing.T) {
	assert.True(t, isKnownHeaderField(headerEndOfEntry))
	for id := 0; id <= 0xff; id++ {
		fieldType := byte(id)
		if fieldType == headerEndOfEntry {
			continue
		}
		h := &header{}
		// Use a 1-byte payload; known fixed-length fields may return a length error,
		// known variable-length fields succeed without appending to UnknownFields,
		// and unknown fields append to UnknownFields.
		_ = h.setField(fieldType, []byte{0x01})
		if isKnownHeaderField(fieldType) {
			assert.Empty(t, h.UnknownFields, "known header field 0x%02x was stored in UnknownFields", fieldType)
		} else {
			assert.Len(t, h.UnknownFields, 1, "unknown header field 0x%02x was not stored in UnknownFields", fieldType)
		}
	}
}
