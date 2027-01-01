package pwsafe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	PasswordExpiryIntervalMax = 3650

	// Record field constants
	recordUUID                   = 0x01
	recordGroup                  = 0x02
	recordTitle                  = 0x03
	recordUsername               = 0x04
	recordNotes                  = 0x05
	recordPassword               = 0x06
	recordCreateTime             = 0x07
	recordPasswordModTime        = 0x08
	recordAccessTime             = 0x09
	recordPasswordExpiry         = 0x0a
	recordModTime                = 0x0c
	recordURL                    = 0x0d
	recordAutotype               = 0x0e
	recordPasswordHistory        = 0x0f
	recordPasswordPolicy         = 0x10
	recordPasswordExpiryInterval = 0x11
	recordRunCommand             = 0x12
	recordDoubleClickAction      = 0x13
	recordEmail                  = 0x14
	recordProtectedEntry         = 0x15
	recordOwnSymbolsForPassword  = 0x16
	recordShiftDoubleClickAction = 0x17
	recordPasswordPolicyName     = 0x18
	recordEndOfEntry             = 0xff
)

// Record The primary type for password DB entries
type Record struct {
	AccessTime             time.Time      // 0x09
	Autotype               string         // 0x0e
	CreateTime             time.Time      // 0x07
	DoubleClickAction      [2]byte        // 0x13
	Email                  string         // 0x14
	Group                  string         // 0x02
	ModTime                time.Time      // 0x0c
	Notes                  string         // 0x05
	OwnSymbolsForPassword  string         // 0x16
	Password               string         // 0x06
	PasswordExpiry         time.Time      // 0x0a
	PasswordExpiryInterval uint32         // 0x11
	PasswordHistory        string         // 0x0f
	PasswordModTime        string         // 0x08
	PasswordPolicy         string         // 0x10
	PasswordPolicyName     string         // 0x18
	ProtectedEntry         byte           // 0x15
	RunCommand             string         // 0x12
	ShiftDoubleClickAction [2]byte        // 0x17
	Title                  string         // 0x03
	UnknownFields          []UnknownField `json:"-"`
	Username               string         // 0x04
	URL                    string         // 0x0d
	UUID                   [16]byte       // 0x01
}

// Clone returns a copy of the record with deep-cloned UnknownFields.
func (r Record) Clone() Record {
	r.UnknownFields = cloneUnknownFields(r.UnknownFields)
	return r
}

// Equal compares two records returning true optionally skipping create/access times and UUID.
func (r Record) Equal(otherRecord Record, skipTimes bool) (bool, error) {
	if r.Autotype != otherRecord.Autotype {
		return false, fmt.Errorf("records don't match, Autotype: %v != %v", r.Autotype, otherRecord.Autotype)
	}
	if r.DoubleClickAction != otherRecord.DoubleClickAction {
		return false, fmt.Errorf("records don't match, DoubleClickAction: %v != %v", r.DoubleClickAction, otherRecord.DoubleClickAction)
	}
	if r.Email != otherRecord.Email {
		return false, fmt.Errorf("records don't match, Email: %v != %v", r.Email, otherRecord.Email)
	}
	if r.Group != otherRecord.Group {
		return false, fmt.Errorf("records don't match, Group: %v != %v", r.Group, otherRecord.Group)
	}
	if r.Notes != otherRecord.Notes {
		return false, errors.New("records don't match, Notes differ")
	}
	if r.Password != otherRecord.Password {
		return false, errors.New("records don't match, Password differs")
	}
	if !r.PasswordExpiry.Equal(otherRecord.PasswordExpiry) {
		return false, fmt.Errorf("records don't match, PasswordExpiry: %v != %v", r.PasswordExpiry, otherRecord.PasswordExpiry)
	}
	if r.PasswordExpiryInterval != otherRecord.PasswordExpiryInterval {
		return false, fmt.Errorf("records don't match, PasswordExpiryInterval: %v != %v", r.PasswordExpiryInterval, otherRecord.PasswordExpiryInterval)
	}
	if r.PasswordHistory != otherRecord.PasswordHistory {
		return false, errors.New("records don't match, PasswordHistory differs")
	}
	if r.PasswordModTime != otherRecord.PasswordModTime {
		return false, fmt.Errorf("records don't match, PasswordModTime: %v != %v", r.PasswordModTime, otherRecord.PasswordModTime)
	}
	if r.PasswordPolicy != otherRecord.PasswordPolicy {
		return false, fmt.Errorf("records don't match, PasswordPolicy: %v != %v", r.PasswordPolicy, otherRecord.PasswordPolicy)
	}
	if r.PasswordPolicyName != otherRecord.PasswordPolicyName {
		return false, fmt.Errorf("records don't match, PasswordPolicyName: %v != %v", r.PasswordPolicyName, otherRecord.PasswordPolicyName)
	}
	if r.ProtectedEntry != otherRecord.ProtectedEntry {
		return false, fmt.Errorf("records don't match, ProtectedEntry: %v != %v", r.ProtectedEntry, otherRecord.ProtectedEntry)
	}
	if r.RunCommand != otherRecord.RunCommand {
		return false, fmt.Errorf("records don't match, RunCommand: %v != %v", r.RunCommand, otherRecord.RunCommand)
	}
	if r.ShiftDoubleClickAction != otherRecord.ShiftDoubleClickAction {
		return false, fmt.Errorf("records don't match, ShiftDoubleClickAction: %v != %v", r.ShiftDoubleClickAction, otherRecord.ShiftDoubleClickAction)
	}
	if r.Title != otherRecord.Title {
		return false, fmt.Errorf("records don't match, Title: %v != %v", r.Title, otherRecord.Title)
	}
	if r.Username != otherRecord.Username {
		return false, fmt.Errorf("records don't match, Username: %v != %v", r.Username, otherRecord.Username)
	}
	if r.URL != otherRecord.URL {
		return false, fmt.Errorf("records don't match, URL: %v != %v", r.URL, otherRecord.URL)
	}
	if r.OwnSymbolsForPassword != otherRecord.OwnSymbolsForPassword {
		return false, errors.New("records don't match, OwnSymbolsForPassword differs")
	}
	if !unknownFieldsEqual(r.UnknownFields, otherRecord.UnknownFields) {
		return false, errors.New("records don't match, UnknownFields differ")
	}

	if !skipTimes {
		if !r.AccessTime.Equal(otherRecord.AccessTime) {
			return false, fmt.Errorf("records don't match, AccessTime: %v != %v", r.AccessTime, otherRecord.AccessTime)
		}
		if !r.CreateTime.Equal(otherRecord.CreateTime) {
			return false, fmt.Errorf("records don't match, CreateTime: %v != %v", r.CreateTime, otherRecord.CreateTime)
		}
		if !r.ModTime.Equal(otherRecord.ModTime) {
			return false, fmt.Errorf("records don't match, ModTime: %v != %v", r.ModTime, otherRecord.ModTime)
		}
		if r.UUID != otherRecord.UUID {
			return false, fmt.Errorf("records don't match, UUID: %v != %v", r.UUID, otherRecord.UUID)
		}
	}

	return true, nil
}

// setField sets the field value based on the ID
func (r *Record) setField(id byte, data []byte) error {
	switch id {
	case recordUUID:
		if len(data) != 16 {
			return errors.New("invalid length for UUID")
		}
		copy(r.UUID[:], data)
	case recordGroup:
		r.Group = string(data)
	case recordTitle:
		r.Title = string(data)
	case recordUsername:
		r.Username = string(data)
	case recordNotes:
		r.Notes = string(data)
	case recordPassword:
		r.Password = string(data)
	case recordCreateTime:
		if len(data) != 4 {
			return fmt.Errorf("invalid length for CreateTime: %d", len(data))
		}
		r.CreateTime = time.Unix(int64(binary.LittleEndian.Uint32(data)), 0)
	case recordPasswordModTime:
		r.PasswordModTime = string(data)
	case recordAccessTime:
		if len(data) != 4 {
			return fmt.Errorf("invalid length for AccessTime: %d", len(data))
		}
		r.AccessTime = time.Unix(int64(binary.LittleEndian.Uint32(data)), 0)
	case recordPasswordExpiry:
		if len(data) != 4 {
			return fmt.Errorf("invalid length for PasswordExpiry: %d", len(data))
		}
		r.PasswordExpiry = time.Unix(int64(binary.LittleEndian.Uint32(data)), 0)
	case recordModTime:
		if len(data) != 4 {
			return fmt.Errorf("invalid length for ModTime: %d", len(data))
		}
		r.ModTime = time.Unix(int64(binary.LittleEndian.Uint32(data)), 0)
	case recordURL:
		r.URL = string(data)
	case recordAutotype:
		r.Autotype = string(data)
	case recordPasswordHistory:
		r.PasswordHistory = string(data)
	case recordPasswordPolicy:
		r.PasswordPolicy = string(data)
	case recordPasswordExpiryInterval:
		if len(data) != 4 {
			return errors.New("invalid length for PasswordExpiryInterval")
		}
		interval := binary.LittleEndian.Uint32(data)
		if interval > PasswordExpiryIntervalMax {
			r.PasswordExpiryInterval = 0
		} else {
			r.PasswordExpiryInterval = interval
		}
	case recordRunCommand:
		r.RunCommand = string(data)
	case recordDoubleClickAction:
		if len(data) != 2 {
			return errors.New("invalid length for DoubleClickAction")
		}
		copy(r.DoubleClickAction[:], data)
	case recordEmail:
		r.Email = string(data)
	case recordProtectedEntry:
		if len(data) != 1 {
			return errors.New("invalid length for ProtectedEntry")
		}
		r.ProtectedEntry = data[0]
	case recordOwnSymbolsForPassword:
		r.OwnSymbolsForPassword = string(data)
	case recordShiftDoubleClickAction:
		if len(data) != 2 {
			return errors.New("invalid length for ShiftDoubleClickAction")
		}
		copy(r.ShiftDoubleClickAction[:], data)
	case recordPasswordPolicyName:
		r.PasswordPolicyName = string(data)
	default:
		r.UnknownFields = append(r.UnknownFields, UnknownField{
			Type: id,
			Data: bytes.Clone(data),
		})
	}
	return nil
}

func isKnownRecordField(id byte) bool {
	switch id {
	case recordUUID, recordGroup, recordTitle, recordUsername, recordNotes,
		recordPassword, recordCreateTime, recordPasswordModTime, recordAccessTime,
		recordPasswordExpiry, recordModTime, recordURL, recordAutotype,
		recordPasswordHistory, recordPasswordPolicy, recordPasswordExpiryInterval,
		recordRunCommand, recordDoubleClickAction, recordEmail, recordProtectedEntry,
		recordOwnSymbolsForPassword, recordShiftDoubleClickAction,
		recordPasswordPolicyName, recordEndOfEntry:
		return true
	default:
		return false
	}
}

func (r *Record) marshaledSizes() (recordSize, hmacSize int) {
	addBytes := func(n int) {
		if n == 0 {
			return
		}
		recordSize += encodedFieldSize(n)
		hmacSize += n
	}

	addBytes(len(r.UUID))
	addBytes(len(r.Group))
	addBytes(len(r.Title))
	addBytes(len(r.Username))
	addBytes(len(r.Notes))
	addBytes(len(r.Password))
	if !r.CreateTime.IsZero() {
		recordSize += encodedFieldSize(4)
		hmacSize += 4
	}
	addBytes(len(r.PasswordModTime))
	if !r.AccessTime.IsZero() {
		recordSize += encodedFieldSize(4)
		hmacSize += 4
	}
	if !r.PasswordExpiry.IsZero() {
		recordSize += encodedFieldSize(4)
		hmacSize += 4
	}
	if !r.ModTime.IsZero() {
		recordSize += encodedFieldSize(4)
		hmacSize += 4
	}
	addBytes(len(r.URL))
	addBytes(len(r.Autotype))
	addBytes(len(r.PasswordHistory))
	addBytes(len(r.PasswordPolicy))
	if r.PasswordExpiryInterval > 0 && r.PasswordExpiryInterval <= PasswordExpiryIntervalMax {
		recordSize += encodedFieldSize(4)
		hmacSize += 4
	}
	addBytes(len(r.RunCommand))
	addBytes(len(r.DoubleClickAction))
	addBytes(len(r.Email))
	if r.ProtectedEntry != 0 {
		recordSize += encodedFieldSize(1)
		hmacSize++
	}
	addBytes(len(r.OwnSymbolsForPassword))
	addBytes(len(r.ShiftDoubleClickAction))
	addBytes(len(r.PasswordPolicyName))
	for _, field := range r.UnknownFields {
		recordSize += encodedFieldSize(len(field.Data))
		hmacSize += len(field.Data)
	}
	// End of entry
	recordSize += encodedFieldSize(0)
	return recordSize, hmacSize
}

// marshal returns the binary format for the record and the values used for hmac calculations
func (r *Record) marshal() ([]byte, []byte, error) {
	recSize, hmacSize := r.marshaledSizes()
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

	writeBytes(recordUUID, r.UUID[:])
	writeBytes(recordGroup, []byte(r.Group))
	writeBytes(recordTitle, []byte(r.Title))
	writeBytes(recordUsername, []byte(r.Username))
	writeBytes(recordNotes, []byte(r.Notes))
	writeBytes(recordPassword, []byte(r.Password))
	if !r.CreateTime.IsZero() {
		writeUint32(recordCreateTime, uint32(r.CreateTime.Unix()))
	}
	writeBytes(recordPasswordModTime, []byte(r.PasswordModTime))
	if !r.AccessTime.IsZero() {
		writeUint32(recordAccessTime, uint32(r.AccessTime.Unix()))
	}
	if !r.PasswordExpiry.IsZero() {
		writeUint32(recordPasswordExpiry, uint32(r.PasswordExpiry.Unix()))
	}
	if !r.ModTime.IsZero() {
		writeUint32(recordModTime, uint32(r.ModTime.Unix()))
	}
	writeBytes(recordURL, []byte(r.URL))
	writeBytes(recordAutotype, []byte(r.Autotype))
	writeBytes(recordPasswordHistory, []byte(r.PasswordHistory))
	writeBytes(recordPasswordPolicy, []byte(r.PasswordPolicy))
	if r.PasswordExpiryInterval > 0 && r.PasswordExpiryInterval <= PasswordExpiryIntervalMax {
		writeUint32(recordPasswordExpiryInterval, r.PasswordExpiryInterval)
	} else if r.PasswordExpiryInterval > PasswordExpiryIntervalMax {
		return nil, nil, fmt.Errorf("PasswordExpiryInterval %d exceeds maximum of %d", r.PasswordExpiryInterval, PasswordExpiryIntervalMax)
	}
	writeBytes(recordRunCommand, []byte(r.RunCommand))
	writeBytes(recordDoubleClickAction, r.DoubleClickAction[:])
	writeBytes(recordEmail, []byte(r.Email))
	if r.ProtectedEntry != 0 {
		writeBytes(recordProtectedEntry, []byte{r.ProtectedEntry})
	}
	writeBytes(recordOwnSymbolsForPassword, []byte(r.OwnSymbolsForPassword))
	writeBytes(recordShiftDoubleClickAction, r.ShiftDoubleClickAction[:])
	writeBytes(recordPasswordPolicyName, []byte(r.PasswordPolicyName))
	if writeErr != nil {
		return nil, nil, writeErr
	}
	for _, field := range r.UnknownFields {
		if field.Type == recordEndOfEntry {
			return nil, nil, fmt.Errorf("unknown record field cannot use end-of-entry type 0x%02x", field.Type)
		}
		if isKnownRecordField(field.Type) {
			return nil, nil, fmt.Errorf("unknown record field cannot use known field type 0x%02x", field.Type)
		}
		if err := writeRawField(recordBuf, hmacBuf, field.Type, field.Data); err != nil {
			return nil, nil, err
		}
	}

	// End of entry
	if err := writeRawField(recordBuf, hmacBuf, recordEndOfEntry, nil); err != nil {
		return nil, nil, err
	}

	ok = true
	return recordBuf.Bytes(), hmacBuf.Bytes(), nil
}
