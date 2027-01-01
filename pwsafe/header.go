package pwsafe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/pborman/uuid"
)

// Header field constants
const (
	headerVersion        = 0x00
	headerUUID           = 0x01
	headerPreferences    = 0x02
	headerTree           = 0x03
	headerLastSave       = 0x04
	headerLastSaveBy     = 0x06
	headerLastSaveUser   = 0x07
	headerLastSaveHost   = 0x08
	headerName           = 0x09
	headerDescription    = 0x0a
	headerFilters        = 0x0b
	headerRecentyUsed    = 0x0f
	headerPasswordPolicy = 0x10
	headerEmptyGroups    = 0x11
	headerEndOfEntry     = 0xff
)

// header defines the fields in the V3 DB header
// The field is the 1 byte hex value of the field type
type header struct {
	Description    string         // 0x0a
	EmptyGroups    []string       // 0x11
	Filters        string         // 0x0b
	LastSave       time.Time      // 0x04
	LastSaveBy     []byte         // 0x06
	LastSaveHost   []byte         // 0x08
	LastSaveUser   []byte         // 0x07
	Name           string         // 0x09
	PasswordPolicy string         // 0x10
	Preferences    string         // 0x02
	RecentyUsed    string         // 0x0f
	Tree           string         // 0x03
	UnknownFields  []UnknownField `json:"-"`
	UUID           [16]byte       // 0x01
	Version        [2]byte        // 0x00
}

func newHeader(name string) header {
	return header{
		Name: name,
		UUID: [16]byte(uuid.NewRandom().Array()),
		// Set the DB version
		Version: [2]byte{0x0E, 0x03},
	}
}

// Clone returns a deep copy of the header, cloning all slice fields.
func (h header) Clone() header {
	h.EmptyGroups = slices.Clone(h.EmptyGroups)
	h.LastSaveBy = bytes.Clone(h.LastSaveBy)
	h.LastSaveHost = bytes.Clone(h.LastSaveHost)
	h.LastSaveUser = bytes.Clone(h.LastSaveUser)
	h.UnknownFields = cloneUnknownFields(h.UnknownFields)
	return h
}

func (h header) Equal(other header) (bool, error) {
	if h.Description != other.Description {
		return false, fmt.Errorf("description fields not equal, %v != %v", h.Description, other.Description)
	}
	if !slices.Equal(h.EmptyGroups, other.EmptyGroups) {
		return false, fmt.Errorf("emptyGroups fields not equal, %v != %v", h.EmptyGroups, other.EmptyGroups)
	}
	if h.Filters != other.Filters {
		return false, fmt.Errorf("filters fields not equal, %v != %v", h.Filters, other.Filters)
	}
	if h.Name != other.Name {
		return false, fmt.Errorf("name fields not equal, %v != %v", h.Name, other.Name)
	}
	if h.PasswordPolicy != other.PasswordPolicy {
		return false, fmt.Errorf("passwordPolicy fields not equal, %v != %v", h.PasswordPolicy, other.PasswordPolicy)
	}
	if h.Preferences != other.Preferences {
		return false, fmt.Errorf("preferences fields not equal, %v != %v", h.Preferences, other.Preferences)
	}
	if h.RecentyUsed != other.RecentyUsed {
		return false, fmt.Errorf("recentyUsed fields not equal, %v != %v", h.RecentyUsed, other.RecentyUsed)
	}
	if h.Tree != other.Tree {
		return false, fmt.Errorf("tree fields not equal, %q != %q", h.Tree, other.Tree)
	}
	if !unknownFieldsEqual(h.UnknownFields, other.UnknownFields) {
		return false, errors.New("unknownFields fields not equal")
	}
	if h.UUID != other.UUID {
		return false, fmt.Errorf("UUID fields not equal, %v != %v", h.UUID, other.UUID)
	}
	if h.Version != other.Version {
		return false, fmt.Errorf("version fields not equal, %v != %v", h.Version, other.Version)
	}

	return true, nil
}

// setField sets the field value based on the ID
func (h *header) setField(id byte, data []byte) error {
	switch id {
	case headerVersion:
		if len(data) != 2 {
			return fmt.Errorf("invalid length for Version: %d", len(data))
		}
		copy(h.Version[:], data)
	case headerUUID:
		if len(data) != 16 {
			return errors.New("invalid length for UUID")
		}
		copy(h.UUID[:], data)
	case headerPreferences:
		h.Preferences = string(data)
	case headerTree:
		h.Tree = string(data)
	case headerLastSave:
		if len(data) != 4 {
			return fmt.Errorf("invalid length for LastSave: %d", len(data))
		}
		h.LastSave = time.Unix(int64(binary.LittleEndian.Uint32(data)), 0)
	case headerLastSaveBy:
		h.LastSaveBy = bytes.Clone(data)
	case headerLastSaveUser:
		h.LastSaveUser = bytes.Clone(data)
	case headerLastSaveHost:
		h.LastSaveHost = bytes.Clone(data)
	case headerName:
		h.Name = string(data)
	case headerDescription:
		h.Description = string(data)
	case headerFilters:
		h.Filters = string(data)
	case headerRecentyUsed:
		h.RecentyUsed = string(data)
	case headerPasswordPolicy:
		h.PasswordPolicy = string(data)
	case headerEmptyGroups:
		h.EmptyGroups = append(h.EmptyGroups, string(data))
	default:
		h.UnknownFields = append(h.UnknownFields, UnknownField{
			Type: id,
			Data: bytes.Clone(data),
		})
	}
	return nil
}

func isKnownHeaderField(id byte) bool {
	switch id {
	case headerVersion, headerUUID, headerPreferences, headerTree,
		headerLastSave, headerLastSaveBy, headerLastSaveUser, headerLastSaveHost,
		headerName, headerDescription, headerFilters, headerRecentyUsed,
		headerPasswordPolicy, headerEmptyGroups, headerEndOfEntry:
		return true
	default:
		return false
	}
}

func (h *header) marshaledSizes() (recordSize, hmacSize int) {
	addBytes := func(n int) {
		if n == 0 {
			return
		}
		recordSize += encodedFieldSize(n)
		hmacSize += n
	}

	addBytes(len(h.Version))
	addBytes(len(h.UUID))
	addBytes(len(h.Preferences))
	addBytes(len(h.Tree))
	if !h.LastSave.IsZero() {
		recordSize += encodedFieldSize(4)
		hmacSize += 4
	}
	addBytes(len(h.LastSaveBy))
	addBytes(len(h.LastSaveUser))
	addBytes(len(h.LastSaveHost))
	addBytes(len(h.Name))
	addBytes(len(h.Description))
	addBytes(len(h.Filters))
	addBytes(len(h.RecentyUsed))
	addBytes(len(h.PasswordPolicy))
	for _, group := range h.EmptyGroups {
		addBytes(len(group))
	}
	for _, field := range h.UnknownFields {
		recordSize += encodedFieldSize(len(field.Data))
		hmacSize += len(field.Data)
	}
	// End of entry
	recordSize += encodedFieldSize(0)
	return recordSize, hmacSize
}

// marshal returns the binary format for the header and the values used for hmac calculations
func (h *header) marshal() ([]byte, []byte, error) {
	recSize, hmacSize := h.marshaledSizes()
	recordBuf := bytes.NewBuffer(make([]byte, 0, recSize))
	hmacBuf := bytes.NewBuffer(make([]byte, 0, hmacSize))
	ok := false
	defer func() {
		if !ok {
			clear(recordBuf.Bytes())
			clear(hmacBuf.Bytes())
		}
	}()

	var writeErr error
	writeBytes := func(id byte, data []byte) {
		if writeErr != nil {
			return
		}
		writeErr = writeBytesField(recordBuf, hmacBuf, id, data)
	}
	writeUint32 := func(id byte, val uint32) {
		if writeErr != nil {
			return
		}
		writeErr = writeUint32Field(recordBuf, hmacBuf, id, val)
	}

	// Version is required and should be first
	writeBytes(headerVersion, h.Version[:])
	writeBytes(headerUUID, h.UUID[:])
	writeBytes(headerPreferences, []byte(h.Preferences))
	writeBytes(headerTree, []byte(h.Tree))
	if !h.LastSave.IsZero() {
		writeUint32(headerLastSave, uint32(h.LastSave.Unix()))
	}
	writeBytes(headerLastSaveBy, h.LastSaveBy)
	writeBytes(headerLastSaveUser, h.LastSaveUser)
	writeBytes(headerLastSaveHost, h.LastSaveHost)
	writeBytes(headerName, []byte(h.Name))
	writeBytes(headerDescription, []byte(h.Description))
	writeBytes(headerFilters, []byte(h.Filters))
	writeBytes(headerRecentyUsed, []byte(h.RecentyUsed))
	writeBytes(headerPasswordPolicy, []byte(h.PasswordPolicy))
	for _, group := range h.EmptyGroups {
		writeBytes(headerEmptyGroups, []byte(group))
	}
	if writeErr != nil {
		return nil, nil, writeErr
	}
	for _, field := range h.UnknownFields {
		if field.Type == headerEndOfEntry {
			return nil, nil, fmt.Errorf("unknown header field cannot use end-of-entry type 0x%02x", field.Type)
		}
		if isKnownHeaderField(field.Type) {
			return nil, nil, fmt.Errorf("unknown header field cannot use known field type 0x%02x", field.Type)
		}
		if err := writeRawField(recordBuf, hmacBuf, field.Type, field.Data); err != nil {
			return nil, nil, err
		}
	}

	// End of entry
	if err := writeRawField(recordBuf, hmacBuf, headerEndOfEntry, nil); err != nil {
		return nil, nil, err
	}

	ok = true
	return recordBuf.Bytes(), hmacBuf.Bytes(), nil
}

// unmarshalHeader takes a byte slice and unmarshals it into a header struct, also returning the next position in the data.
func unmarshalHeader(data []byte) (header, int, error) {
	var h header
	size, err := unmarshalFields(data, headerEndOfEntry, &h)
	return h, size, err
}
