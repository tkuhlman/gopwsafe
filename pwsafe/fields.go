package pwsafe

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"

	"golang.org/x/crypto/twofish"
)

// UnknownField represents an unrecognized field in a V3 header or record,
// preserved as raw bytes for forward compatibility per the Password Safe V3 specification.
type UnknownField struct {
	Type byte
	Data []byte
}

func unknownFieldsEqual(a, b []UnknownField) bool {
	return slices.EqualFunc(a, b, func(x, y UnknownField) bool {
		return x.Type == y.Type && bytes.Equal(x.Data, y.Data)
	})
}

func cloneUnknownFields(fields []UnknownField) []UnknownField {
	if fields == nil {
		return nil
	}
	cloned := make([]UnknownField, len(fields))
	for i, f := range fields {
		cloned[i] = UnknownField{
			Type: f.Type,
			Data: bytes.Clone(f.Data),
		}
	}
	return cloned
}

// fieldSetter interface for types that can set fields by ID.
type fieldSetter interface {
	setField(id byte, data []byte) error
}

// encodedFieldSize returns the block-aligned byte size of a single V3 field with payload length dataLen.
func encodedFieldSize(dataLen int) int {
	usedBlockSpace := ((dataLen % twofish.BlockSize) + 5) % twofish.BlockSize
	padLen := 0
	if usedBlockSpace != 0 {
		padLen = twofish.BlockSize - usedBlockSpace
	}
	return dataLen + 5 + padLen
}

func writeRawField(recordBuf, hmacBuf *bytes.Buffer, id byte, data []byte) error {
	size := len(data)
	if uint64(size) > math.MaxUint32 {
		return fmt.Errorf("field 0x%02x length %d exceeds maximum uint32", id, size)
	}

	// Write to HMAC buffer
	hmacBuf.Write(data)

	// Write length
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(size))
	recordBuf.Write(lenBuf[:])
	// Write ID
	recordBuf.WriteByte(id)
	// Write Data
	recordBuf.Write(data)

	// Write Padding
	usedBlockSpace := ((size % twofish.BlockSize) + 5) % twofish.BlockSize
	if usedBlockSpace != 0 {
		pad, err := pseudoRandomBytes(twofish.BlockSize - usedBlockSpace)
		if err != nil {
			return err
		}
		recordBuf.Write(pad)
	}
	return nil
}

func writeBytesField(recordBuf, hmacBuf *bytes.Buffer, id byte, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	return writeRawField(recordBuf, hmacBuf, id, data)
}

func writeUint32Field(recordBuf, hmacBuf *bytes.Buffer, id byte, val uint32) error {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], val)
	return writeRawField(recordBuf, hmacBuf, id, buf[:])
}

// scanFields walks block-aligned V3 fields until endType is encountered,
// invoking onField for each non-end field and returning total bytes consumed.
func scanFields(data []byte, endType byte, onField func(id byte, fieldData []byte) error) (int, error) {
	fieldStart := 0
	for {
		if len(data)-fieldStart < 5 {
			return 0, errors.New("no END field found when UnMarshaling")
		}
		startOffset := fieldStart
		fieldLength := binary.LittleEndian.Uint32(data[fieldStart : fieldStart+4])
		btype := data[fieldStart+4]
		if uint64(fieldLength) > uint64(len(data)-fieldStart-5) {
			return 0, fmt.Errorf("invalid field length %d at offset %d, exceeds data length %d", fieldLength, startOffset, len(data))
		}
		length := int(fieldLength)
		fieldData := data[fieldStart+5 : fieldStart+length+5]
		fieldStart += length + 5
		// The next field must start on a block boundary
		padLen := 0
		if blockmod := fieldStart % twofish.BlockSize; blockmod != 0 {
			padLen = twofish.BlockSize - blockmod
		}
		if padLen > len(data)-fieldStart {
			return 0, fmt.Errorf("invalid field padding at offset %d, exceeds data length %d", startOffset, len(data))
		}
		fieldStart += padLen

		if btype == endType {
			if length != 0 {
				return 0, fmt.Errorf("invalid END field length %d, expected 0", length)
			}
			return fieldStart, nil
		}

		if onField != nil {
			if err := onField(btype, fieldData); err != nil {
				return fieldStart, err
			}
		}
	}
}

// unmarshalFields parses block-aligned V3 fields until endType is encountered,
// returning total bytes consumed and any error.
func unmarshalFields(data []byte, endType byte, setter fieldSetter) (int, error) {
	var onField func(id byte, fieldData []byte) error
	if setter != nil {
		onField = setter.setField
	}
	return scanFields(data, endType, onField)
}
