package pwsafe

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/twofish"
)

var Version = "dev"

type encryptedV3 struct {
	data          []byte
	header        header
	encryptionKey [32]byte
	hmacKey       [32]byte
	cbcIV         [16]byte
	hmac          [32]byte
}

func (s *encryptedV3) clearSecrets() {
	clear(s.encryptionKey[:])
	clear(s.hmacKey[:])
	clear(s.cbcIV[:])
	clear(s.hmac[:])
}

// Encrypt the data in the db building it up in memory then writing to the writer, returns error
func (db *V3) Encrypt(dbBuf io.Writer) error {
	staged, err := db.encryptStaged()
	if err != nil {
		return err
	}
	defer staged.clearSecrets()
	if _, err := dbBuf.Write(staged.data); err != nil {
		return err
	}
	db.commitEncrypted(staged)
	return nil
}

func (db *V3) commitEncrypted(staged *encryptedV3) {
	db.Header = staged.header
	db.EncryptionKey = staged.encryptionKey
	db.HMACKey = staged.hmacKey
	db.CBCIV = staged.cbcIV
	db.HMAC = staged.hmac
}

func (db *V3) encryptStaged() (*encryptedV3, error) {
	if db == nil {
		return nil, errors.New("database is nil")
	}
	if db.Iter == 0 || db.StretchedKey == [sha256.Size]byte{} {
		return nil, errors.New("database password is not initialized")
	}
	if db.Iter > MaxDecryptIterations {
		return nil, fmt.Errorf("invalid iteration count %d: exceeds maximum of %d", db.Iter, MaxDecryptIterations)
	}

	// Prepare updated header on a copy so db is not mutated if marshaling or writing fails.
	hdr := db.Header.Clone()
	hdr.LastSave = time.Now()
	hdr.Version = [2]byte{0x10, 0x03} // DB Format version 0x0310
	hdr.LastSaveBy = []byte("github.com/tkuhlman/gopwsafe " + Version)

	// Marshal and validate core db values before mutating db or writing output.
	// Note the version field needs to be first and is required.
	headerBytes, headerValues, err := hdr.marshal()
	if err != nil {
		return nil, err
	}
	defer clear(headerBytes)
	defer clear(headerValues)

	recordBytes, recordValues, err := db.marshalRecords()
	if err != nil {
		return nil, err
	}
	defer clear(recordBytes)
	defer clear(recordValues)

	payload := make([]byte, len(headerBytes)+len(recordBytes))
	defer clear(payload)
	copy(payload, headerBytes)
	copy(payload[len(headerBytes):], recordBytes)

	// Stage cryptographic state on a local copy so db remains unchanged on error.
	tmp := V3{
		Salt:         db.Salt,
		Iter:         db.Iter,
		StretchedKey: db.StretchedKey,
	}
	defer func() {
		clear(tmp.StretchedKey[:])
		clear(tmp.EncryptionKey[:])
		clear(tmp.HMACKey[:])
	}()

	var out bytes.Buffer
	// Set unencrypted DB headers
	out.WriteString("PWS3")
	// Add salt and iter neither of which can change without knowing the password as the stretchedkey will need recalculating.
	// use db.SetPassword() to change the password
	out.Write(tmp.Salt[:])
	var iterBuf [4]byte
	binary.LittleEndian.PutUint32(iterBuf[:], tmp.Iter)
	out.Write(iterBuf[:])

	// Add the stretchedKey Hash and refresh the encryption keys adding them encrypted
	stretchedSHA := sha256.Sum256(tmp.StretchedKey[:])
	out.Write(stretchedSHA[:])
	if err := tmp.refreshEncryptedKeys(&out); err != nil {
		return nil, err
	}

	// calculate and add cbc initial value
	if _, err := rand.Read(tmp.CBCIV[:]); err != nil {
		return nil, err
	}
	out.Write(tmp.CBCIV[:])

	// encrypt the dbBlocks in-place and write them
	dbTwoFish, err := twofish.NewCipher(tmp.EncryptionKey[:])
	if err != nil {
		return nil, err
	}
	cbcTwoFish := cipher.NewCBCEncrypter(dbTwoFish, tmp.CBCIV[:])
	cbcTwoFish.CryptBlocks(payload, payload)
	out.Write(payload)

	// Add the EOF and HMAC
	out.WriteString("PWS3-EOFPWS3-EOF")
	tmp.calculateHMAC(headerValues, recordValues)
	out.Write(tmp.HMAC[:])

	return &encryptedV3{
		data:          out.Bytes(),
		header:        hdr,
		encryptionKey: tmp.EncryptionKey,
		hmacKey:       tmp.HMACKey,
		cbcIV:         tmp.CBCIV,
		hmac:          tmp.HMAC,
	}, nil
}

// marshalRecords return the binary format for the Records as specified in the spec and the record values used for hmac calculations
func (db *V3) marshalRecords() ([]byte, []byte, error) {
	totalRecordSize := 0
	totalHMACSize := 0
	for _, record := range db.Records {
		// for each record UUID, Title and Password fields are mandatory all others are optional
		if record.Title == "" || record.Password == "" {
			return nil, nil, fmt.Errorf("title or password is not set, invalid record, title %s", record.Title)
		}
		rSize, hSize := record.marshaledSizes()
		totalRecordSize += rSize
		totalHMACSize += hSize
	}

	records := make([]byte, 0, totalRecordSize)
	dataBytes := make([]byte, 0, totalHMACSize)
	ok := false
	defer func() {
		if !ok {
			clear(records)
			clear(dataBytes)
		}
	}()

	for _, record := range db.Records {
		// finally call marshalRecord for this record
		rBytes, hmacBytes, err := record.marshal()
		if err != nil {
			return nil, nil, err
		}
		records = append(records, rBytes...)
		dataBytes = append(dataBytes, hmacBytes...)
		clear(rBytes)
		clear(hmacBytes)
	}

	ok = true
	return records, dataBytes, nil
}

// pseudoRandomBytes generates a slice of bytes filled with cryptographically secure random data.
func pseudoRandomBytes(size int) ([]byte, error) {
	r := make([]byte, size)
	if _, err := rand.Read(r); err != nil {
		return nil, err
	}
	return r, nil
}

// re-calculate and add to the db new encryption key and hmac key then encrypt with and return the encrypted bytes
func (db *V3) refreshEncryptedKeys(buf io.Writer) error {
	_, err := rand.Read(db.EncryptionKey[:])
	if err != nil {
		return err
	}
	_, err = rand.Read(db.HMACKey[:])
	if err != nil {
		return err
	}
	keyTwoFish, err := twofish.NewCipher(db.StretchedKey[:])
	if err != nil {
		return err
	}
	var encrypted [16]byte
	for _, block := range [][]byte{db.EncryptionKey[:16], db.EncryptionKey[16:], db.HMACKey[:16], db.HMACKey[16:]} {
		keyTwoFish.Encrypt(encrypted[:], block)
		if _, err := buf.Write(encrypted[:]); err != nil {
			return err
		}
	}
	return nil
}
