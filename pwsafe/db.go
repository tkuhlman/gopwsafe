// The database type for a Password Safe V3 database
// The db specification - https://github.com/pwsafe/pwsafe/blob/master/docs/formatV3.txt

package pwsafe

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/pborman/uuid"
)

// V3 The type representing a password safe v3 database
type V3 struct {
	CBCIV         [16]byte //Random initial value for CBC
	EncryptionKey [32]byte
	Header        header
	HMAC          [32]byte //32bytes keyed-hash MAC with SHA-256 as the hash function.
	HMACKey       [32]byte
	Iter          uint32 //the number of iterations on the hash function to create the stretched key
	LastMod       time.Time
	LastSavePath  string
	Records       map[[16]byte]Record //the key is the record's UUID
	Salt          [32]byte
	StretchedKey  [sha256.Size]byte
}

// NewV3 - create and initialize a new pwsafe.V3 db
func NewV3(name, password string) *V3 {
	var db V3
	db.Header = newHeader(name)
	db.Records = make(map[[16]byte]Record)

	// Set the password
	db.SetPassword(password)
	return &db
}

// DeleteRecord Removes a record from the db by its UUID
func (db *V3) DeleteRecord(id [16]byte) {
	delete(db.Records, id)
	db.LastMod = time.Now()
}

// RecordByTitle returns the first record found with a matching title.
func (db V3) RecordByTitle(title string) (Record, bool) {
	for _, record := range db.Records {
		if record.Title == title {
			return record.Clone(), true
		}
	}
	return Record{}, false
}

// Equal compares the content of two V3 DBs except for LastSave fields and fields with transient or changing values.
func (db *V3) Equal(other *V3) (bool, error) {
	if matches, err := db.Header.Equal(other.Header); !matches || err != nil {
		return matches, err
	}

	// compare records
	if len(db.Records) != len(other.Records) {
		return false, fmt.Errorf("record lengths don't match, %v != %v", len(db.Records), len(other.Records))
	}
	for uuidVal, record := range db.Records {
		otherRecord, prs := other.Records[uuidVal]
		if !prs {
			return false, fmt.Errorf("record with UUID %x not found in other db", uuidVal)
		}
		equal, err := record.Equal(otherRecord, true)
		if !equal {
			return false, err
		}
	}
	return true, nil
}

// Groups Returns an slice of strings which match all groups used by records in the DB
func (db V3) Groups() []string {
	groups := make([]string, 0, len(db.Records))
	groupSet := make(map[string]bool)
	for _, value := range db.Records {
		if _, prs := groupSet[value.Group]; !prs {
			groupSet[value.Group] = true
			groups = append(groups, value.Group)
		}
	}
	sort.Strings(groups)
	return groups
}

// List Returns the titles of all the records in the db.
func (db V3) List() []string {
	entries := make([]string, 0, len(db.Records))
	for _, value := range db.Records {
		entries = append(entries, value.Title)
	}
	sort.Strings(entries)
	return entries
}

// ListByGroup Returns the list of record titles that have the given group.
func (db V3) ListByGroup(group string) []string {
	entries := make([]string, 0, len(db.Records))
	for _, value := range db.Records {
		if value.Group == group {
			entries = append(entries, value.Title)
		}
	}
	sort.Strings(entries)
	return entries
}

// Search returns hex-encoded UUIDs of records matching all whitespace-separated terms in query.
// When namesOnly is true only title and group are searched; otherwise username,
// URL, and notes are included. Password is never searched.
func (db V3) Search(query string, namesOnly bool) []string {
	terms := strings.Fields(strings.ToLower(query))
	if len(terms) == 0 {
		var results []string
		for _, rec := range db.Records {
			results = append(results, fmt.Sprintf("%x", rec.UUID))
		}
		sort.Strings(results)
		return results
	}
	var results []string
	for _, rec := range db.Records {
		var hay string
		if namesOnly {
			hay = strings.ToLower(rec.Title + "\n" + rec.Group)
		} else {
			hay = strings.ToLower(rec.Title + "\n" + rec.Group + "\n" + rec.Username + "\n" + rec.URL + "\n" + rec.Notes)
		}
		match := true
		for _, t := range terms {
			if !strings.Contains(hay, t) {
				match = false
				break
			}
		}
		if match {
			results = append(results, fmt.Sprintf("%x", rec.UUID))
		}
	}
	sort.Strings(results)
	return results
}

// NeedsSave Returns true if the db has unsaved modifiations
func (db V3) NeedsSave() bool {
	return db.Header.LastSave.Before(db.LastMod)
}

// SetPassword Sets the password that will be used to encrypt the file on next save
func (db *V3) SetPassword(pw string) error {
	// First recalculate the Salt and set iter
	db.Iter = 86000
	if _, err := rand.Read(db.Salt[:]); err != nil {
		return err
	}
	db.calculateStretchKey(pw)
	db.LastMod = time.Now()
	return nil
}

// SetRecord Adds or updates a record in the db, returning the record's UUID
func (db *V3) SetRecord(record Record) [16]byte {
	now := time.Now()
	if record.UUID == [16]byte{} {
		record.UUID = [16]byte(uuid.NewRandom().Array())
	}
	//detect if there have been changes and only update if needed
	oldRecord, prs := db.Records[record.UUID]
	if prs {
		equal, _ := oldRecord.Equal(record, false)
		if equal {
			return record.UUID
		}
	} else if record.CreateTime.IsZero() {
		record.CreateTime = now
	}

	if prs && record.CreateTime.IsZero() {
		record.CreateTime = oldRecord.CreateTime
	}

	record.ModTime = now
	db.Records[record.UUID] = record.Clone()
	db.LastMod = now
	return record.UUID
}

func (db *V3) computeHMAC(chunks ...[]byte) [32]byte {
	hmacHash := hmac.New(sha256.New, db.HMACKey[:])
	for _, chunk := range chunks {
		hmacHash.Write(chunk)
	}
	var sum [32]byte
	copy(sum[:], hmacHash.Sum(nil))
	return sum
}

// calculateHMAC calculate and set db.HMAC for the unencrypted data using HMACKey
func (db *V3) calculateHMAC(chunks ...[]byte) {
	db.HMAC = db.computeHMAC(chunks...)
}

// calculateStretchKey Using the db Salt and Iter along with the passwd calculate the stretch key
func (db *V3) calculateStretchKey(passwd string) {
	salted := make([]byte, len(passwd)+len(db.Salt))
	defer clear(salted)
	copy(salted, passwd)
	copy(salted[len(passwd):], db.Salt[:])

	stretched := sha256.Sum256(salted)
	defer clear(stretched[:])
	for i := uint32(0); i < db.Iter; i++ {
		stretched = sha256.Sum256(stretched[:])
	}
	db.StretchedKey = stretched
}
