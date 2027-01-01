package pwsafe

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/pborman/uuid"
	"golang.org/x/crypto/twofish"
)

const (
	// MaxDecryptIterations bounds the V3 key-stretching iteration count accepted
	// by Decrypt to prevent unbounded CPU consumption on malicious inputs.
	MaxDecryptIterations uint32 = 16_777_216

	// MaxEncryptedDBSize bounds the encrypted payload size (in bytes) read by
	// Decrypt before the PWS3-EOF marker to prevent unbounded memory growth.
	MaxEncryptedDBSize = 64 << 20 // 64 MiB
)

var eofMarker = [twofish.BlockSize]byte{'P', 'W', 'S', '3', '-', 'E', 'O', 'F', 'P', 'W', 'S', '3', '-', 'E', 'O', 'F'}

// Decrypt Decrypts the data in the reader using the given password and populates the information into the db
func (db *V3) Decrypt(reader io.Reader, passwd string) (int, error) {
	return db.decryptWithLimits(reader, passwd, MaxDecryptIterations, MaxEncryptedDBSize)
}

func (db *V3) decryptWithLimits(reader io.Reader, passwd string, maxIter uint32, maxEncryptedSize int) (int, error) {
	cr := &CountingReader{Reader: reader}
	var parsed V3
	defer func() {
		clear(parsed.StretchedKey[:])
		clear(parsed.EncryptionKey[:])
		clear(parsed.HMACKey[:])
	}()

	// The TAG is 4 ascii characters, should be "PWS3"
	tag := make([]byte, 4)
	if _, err := io.ReadFull(cr, tag); err != nil {
		return cr.BytesRead, err
	}
	if string(tag) != "PWS3" {
		return cr.BytesRead, errors.New("file is not a valid Password Safe v3 file")
	}

	// Read the Salt
	if _, err := io.ReadFull(cr, parsed.Salt[:]); err != nil {
		return cr.BytesRead, err
	}

	// Read iter
	if err := binary.Read(cr, binary.LittleEndian, &parsed.Iter); err != nil {
		return cr.BytesRead, err
	}
	if parsed.Iter == 0 || parsed.Iter > maxIter {
		return cr.BytesRead, fmt.Errorf("invalid iteration count %d: must be between 1 and %d", parsed.Iter, maxIter)
	}

	// Verify the password in constant time
	parsed.calculateStretchKey(passwd)
	var keyHash [sha256.Size]byte
	if _, err := io.ReadFull(cr, keyHash[:]); err != nil {
		return cr.BytesRead, err
	}
	expectedKeyHash := sha256.Sum256(parsed.StretchedKey[:])
	if subtle.ConstantTimeCompare(keyHash[:], expectedKeyHash[:]) != 1 {
		return cr.BytesRead, errors.New("invalid password")
	}

	//extract the encryption and hmac keys
	keyData := make([]byte, 64)
	defer clear(keyData)
	if _, err := io.ReadFull(cr, keyData); err != nil {
		return cr.BytesRead, err
	}
	parsed.extractKeys(keyData)

	if _, err := io.ReadFull(cr, parsed.CBCIV[:]); err != nil {
		return cr.BytesRead, err
	}

	// All following fields are encrypted with twofish in CBC mode until the EOF, find the EOF
	var encryptedDB []byte
	var blockBytes [twofish.BlockSize]byte
	for {
		if _, err := io.ReadFull(cr, blockBytes[:]); err != nil {
			return cr.BytesRead, err
		}

		if blockBytes == eofMarker {
			break
		}
		if len(encryptedDB)+twofish.BlockSize > maxEncryptedSize {
			return cr.BytesRead, fmt.Errorf("encrypted database size exceeds maximum of %d bytes", maxEncryptedSize)
		}
		encryptedDB = append(encryptedDB, blockBytes[:]...)
	}

	block, err := twofish.NewCipher(parsed.EncryptionKey[:])
	if err != nil {
		return cr.BytesRead, err
	}
	decrypter := cipher.NewCBCDecrypter(block, parsed.CBCIV[:])
	decryptedDB := encryptedDB // Decrypt in-place; the EOF and HMAC are after the encrypted section
	defer clear(decryptedDB)
	decrypter.CryptBlocks(decryptedDB, encryptedDB)

	// Verify expected end of data
	expectedHMAC := make([]byte, 32)
	if _, err := io.ReadFull(cr, expectedHMAC); err != nil {
		return cr.BytesRead, err
	}

	// Verify HMAC before parsing/validating field values so tampered ciphertexts
	// cannot trigger plaintext-dependent parse errors or populate untrusted state.
	// Always execute hmac.Equal even if framing failed to reduce timing signal.
	calculatedHMAC, hmacErr := parsed.computeDecryptedHMAC(decryptedDB)
	hmacMatch := hmac.Equal(calculatedHMAC[:], expectedHMAC)
	if hmacErr != nil || !hmacMatch {
		return cr.BytesRead, errors.New("error calculated HMAC does not match read HMAC")
	}

	// UnMarshal the authenticated decrypted DB, first the header
	hdr, hdrSize, err := unmarshalHeader(decryptedDB)
	if err != nil {
		return cr.BytesRead, fmt.Errorf("error parsing the unencrypted header - %w", err)
	}

	records, err := unmarshalRecords(decryptedDB[hdrSize:])
	if err != nil {
		return cr.BytesRead, fmt.Errorf("error parsing the unencrypted records - %w", err)
	}

	// Ensure the DB has a UUID
	if hdr.UUID == [16]byte{} {
		hdr.UUID = [16]byte(uuid.NewRandom().Array())
	}

	parsed.HMAC = calculatedHMAC
	parsed.Header = hdr
	parsed.Records = records
	parsed.LastSavePath = db.LastSavePath
	*db = parsed

	return cr.BytesRead, nil
}

// computeDecryptedHMAC scans the block-aligned V3 framing without parsing field values
// and computes the SHA-256 HMAC over all header and record field payloads.
// Both valid-framing and framing-error paths hash the remaining byte budget and run
// two HMAC finalizations so both paths process len(decryptedDB) total bytes and minimize
// timing differences between malformed framing and invalid MACs.
func (db *V3) computeDecryptedHMAC(decryptedDB []byte) ([32]byte, error) {
	hmacHash := hmac.New(sha256.New, db.HMACKey[:])
	bytesHashed := 0
	writeField := func(_ byte, fieldData []byte) error {
		hmacHash.Write(fieldData)
		bytesHashed += len(fieldData)
		return nil
	}

	var scanErr error
	hdrSize, err := scanFields(decryptedDB, headerEndOfEntry, writeField)
	if err != nil {
		scanErr = err
	} else {
		for recordStart := hdrSize; recordStart < len(decryptedDB); {
			recordLen, err := scanFields(decryptedDB[recordStart:], recordEndOfEntry, writeField)
			if err != nil {
				scanErr = err
				break
			}
			recordStart += recordLen
		}
	}

	var sum [sha256.Size]byte
	hmacHash.Sum(sum[:0])

	// Hash the remaining byte budget (len(decryptedDB) - bytesHashed) and run a second
	// finalization on every path so valid framing and framing errors do equal work.
	if remaining := len(decryptedDB) - bytesHashed; remaining > 0 {
		hmacHash.Write(decryptedDB[:remaining])
	}
	var dummySum [sha256.Size]byte
	hmacHash.Sum(dummySum[:0])

	return sum, scanErr
}

// CountingReader wraps an io.Reader and counts the bytes read
type CountingReader struct {
	io.Reader
	BytesRead int
}

func (r *CountingReader) Read(p []byte) (n int, err error) {
	n, err = r.Reader.Read(p)
	r.BytesRead += n
	return n, err
}

// Pull encryptionKey and HMAC key from the 64byte keyData
func (db *V3) extractKeys(keyData []byte) {
	c, _ := twofish.NewCipher(db.StretchedKey[:])
	c.Decrypt(db.EncryptionKey[:16], keyData[:16])
	c.Decrypt(db.EncryptionKey[16:], keyData[16:32])
	c.Decrypt(db.HMACKey[:16], keyData[32:48])
	c.Decrypt(db.HMACKey[16:], keyData[48:64])
}

// unmarshalRecords unmarshals all records into a map keyed by UUID.
// The EOF string records end with is "PWS3-EOFPWS3-EOF"
func unmarshalRecords(records []byte) (map[[16]byte]Record, error) {
	recordStart := 0
	parsedRecords := make(map[[16]byte]Record)
	for recordStart < len(records) {
		record := &Record{}
		recordLength, err := unmarshalRecord(records[recordStart:], record)
		if err != nil {
			return nil, fmt.Errorf("error parsing record - %w", err)
		}
		if record.UUID == [16]byte{} {
			record.UUID = [16]byte(uuid.NewRandom().Array())
		}
		parsedRecords[record.UUID] = *record
		recordStart += recordLength
	}

	return parsedRecords, nil
}

// unmarshalRecord unmarshals a single record from records into setter,
// returning record size and any error.
func unmarshalRecord(records []byte, setter fieldSetter) (int, error) {
	return unmarshalFields(records, recordEndOfEntry, setter)
}
