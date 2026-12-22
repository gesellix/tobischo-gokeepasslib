package gokeepasslib

import (
	"bytes"
	"math/rand"
	"os"
	"reflect"
	"testing"
)

const urlValue = "http://github.com"

// Encode database v3.1
func TestEncodeFile31(t *testing.T) {
	// Open file
	file, err := os.Open("tests/kdbx3/example.kdbx")
	if err != nil {
		t.Fatalf("Failed to open keepass file: %s", err)
	}
	defer file.Close()

	// Decode database
	db := NewDatabase()
	db.Credentials = NewPasswordCredentials("abcdefg12345678")
	err = NewDecoder(file).Decode(db)
	if err != nil {
		t.Fatalf("Failed to decode file: %s", err)
	}

	// Unlock entries
	err = db.UnlockProtectedEntries()
	if err != nil {
		t.Fatalf("Problem unlocking entries. %s", err)
	}

	//
	// Test encode system on db
	//
	f, err := os.Create("tests/kdbx3/tmp.kdbx")
	if err != nil {
		t.Fatalf("Failed to open file for writing: %s", err)
	}

	// Change the value of an entry element to see if the change stays after decoding
	db.Content.Root.Groups[0].Groups[0].Entries[0].Get("URL").Value.Content = urlValue
	// apply a custom item
	db.Content.Root.Groups[0].Groups[0].Entries[0].CustomIconUUID = UUID{
		0xde, 0xad, 0xbe, 0xef,
		0xc0, 0xff, 0xee, 0xde,
		0xed, 0x01, 0x23, 0x45,
		0x67, 0x89, 0xab, 0xcd,
	}
	db.Content.Meta.CustomIcons = []CustomIcon{
		{
			UUID: UUID{
				0xde, 0xad, 0xbe, 0xef,
				0xc0, 0xff, 0xee, 0xde,
				0xed, 0x01, 0x23, 0x45,
				0x67, 0x89, 0xab, 0xcd,
			},
			Data: encodedIcon,
		},
	}

	// Lock entries
	err = db.LockProtectedEntries()
	if err != nil {
		t.Fatalf("Problem locking entries. %s", err)
	}

	// Test encoding
	enc := NewEncoder(f)
	err = enc.Encode(db)
	if err != nil {
		t.Fatalf("Failed to encode file: %s", err)
	}

	// Open the new database
	tmpfile, err := os.Open("tests/kdbx3/tmp.kdbx")
	if err != nil {
		t.Fatalf("Failed to open keepass file: %s", err)
	}
	defer tmpfile.Close()

	// Decode the new database
	db = NewDatabase()
	db.Credentials = NewPasswordCredentials("abcdefg12345678")
	err = NewDecoder(tmpfile).Decode(db)
	if err != nil {
		t.Fatalf("Failed to decode temporary file: %s", err)
	}

	// Unlock entries
	err = db.UnlockProtectedEntries()
	if err != nil {
		t.Fatalf("Problem unlocking entries. %s", err)
	}

	// Test password matching
	pw := db.Content.Root.Groups[0].Groups[0].Entries[0].GetPassword()
	if pw != password {
		t.Fatalf(
			"Failed to decode password: should be 'Password' not '%s'",
			pw,
		)
	}

	// Test new value matching
	url := db.Content.Root.Groups[0].Groups[0].Entries[0].GetContent("URL")
	if url != urlValue {
		t.Fatalf(
			"Failed to decode url: should be 'http://github.com' not '%s'",
			url,
		)
	}

	if !reflect.DeepEqual(
		db.Content.Root.Groups[0].Groups[0].Entries[0].CustomIconUUID,
		UUID{
			0xde, 0xad, 0xbe, 0xef,
			0xc0, 0xff, 0xee, 0xde,
			0xed, 0x01, 0x23, 0x45,
			0x67, 0x89, 0xab, 0xcd,
		},
	) {
		t.Fatal("Failed to properly encode Custom ICON URL")
	}
	if !reflect.DeepEqual(
		db.Content.Meta.CustomIcons[0],
		CustomIcon{
			UUID: UUID{
				0xde, 0xad, 0xbe, 0xef,
				0xc0, 0xff, 0xee, 0xde,
				0xed, 0x01, 0x23, 0x45,
				0x67, 0x89, 0xab, 0xcd,
			},
			Data: encodedIcon,
		},
	) {
		t.Fatal("Failed to properly store a custom icon in the Meta block")
	}
}

// Encode database v4.0
func TestEncodeFile4(t *testing.T) {
	// Open file
	file, err := os.Open("tests/kdbx4/example.kdbx")
	if err != nil {
		t.Fatalf("Failed to open keepass file: %s", err)
	}
	defer file.Close()

	// Decode database
	db := NewDatabase()
	db.Credentials = NewPasswordCredentials("abcdefg12345678")
	err = NewDecoder(file).Decode(db)
	if err != nil {
		t.Fatalf("Failed to decode file: %s", err)
	}

	// Unlock entries
	err = db.UnlockProtectedEntries()
	if err != nil {
		t.Fatalf("Problem unlocking entries. %s", err)
	}

	//
	// Test encode system on db
	//
	f, err := os.Create("tests/kdbx4/tmp.kdbx")
	if err != nil {
		t.Fatalf("Failed to open file for writing: %s", err)
	}

	// Change the value of an entry element to see if the change stays after decoding
	db.Content.Root.Groups[0].Groups[0].Entries[0].Get("URL").Value.Content = urlValue
	db.Content.Root.Groups[0].Groups[0].Entries[0].CustomIconUUID = UUID{
		0xde, 0xad, 0xbe, 0xef,
		0xc0, 0xff, 0xee, 0xde,
		0xed, 0x01, 0x23, 0x45,
		0x67, 0x89, 0xab, 0xcd,
	}
	db.Content.Meta.CustomIcons = []CustomIcon{
		{
			UUID: UUID{
				0xde, 0xad, 0xbe, 0xef,
				0xc0, 0xff, 0xee, 0xde,
				0xed, 0x01, 0x23, 0x45,
				0x67, 0x89, 0xab, 0xcd,
			},
			Data: encodedIcon,
		},
	}

	// Lock entries
	err = db.LockProtectedEntries()
	if err != nil {
		t.Fatalf("Problem locking entries. %s", err)
	}

	// Test encoding
	enc := NewEncoder(f)
	err = enc.Encode(db)
	if err != nil {
		t.Fatalf("Failed to encode file: %s", err)
	}

	// Open the new database
	tmpfile, err := os.Open("tests/kdbx4/tmp.kdbx")
	if err != nil {
		t.Fatalf("Failed to open keepass file: %s", err)
	}
	defer tmpfile.Close()

	// Decode the new database
	db = NewDatabase()
	db.Credentials = NewPasswordCredentials("abcdefg12345678")
	err = NewDecoder(tmpfile).Decode(db)
	if err != nil {
		t.Fatalf("Failed to decode temporary file: %s", err)
	}

	// Unlock entries
	err = db.UnlockProtectedEntries()
	if err != nil {
		t.Fatalf("Problem unlocking entries. %s", err)
	}

	// Test password matching
	pw := db.Content.Root.Groups[0].Groups[0].Entries[0].GetPassword()
	if pw != password {
		t.Fatalf(
			"Failed to decode password: should be 'Password' not '%s'",
			pw,
		)
	}

	// Test new value matching
	url := db.Content.Root.Groups[0].Groups[0].Entries[0].GetContent("URL")
	if url != urlValue {
		t.Fatalf(
			"Failed to decode url: should be 'http://github.com' not '%s'",
			url,
		)
	}
	if !reflect.DeepEqual(
		db.Content.Root.Groups[0].Groups[0].Entries[0].CustomIconUUID,
		UUID{
			0xde, 0xad, 0xbe, 0xef,
			0xc0, 0xff, 0xee, 0xde,
			0xed, 0x01, 0x23, 0x45,
			0x67, 0x89, 0xab, 0xcd,
		},
	) {
		t.Fatal("Failed to properly encode Custom ICON URL")
	}
	if !reflect.DeepEqual(
		db.Content.Meta.CustomIcons[0],
		CustomIcon{
			UUID: UUID{
				0xde, 0xad, 0xbe, 0xef,
				0xc0, 0xff, 0xee, 0xde,
				0xed, 0x01, 0x23, 0x45,
				0x67, 0x89, 0xab, 0xcd,
			},
			Data: encodedIcon,
		},
	) {
		t.Fatal("Failed to properly store a custom icon in the Meta block")
	}
}

// Encode database v4.0 without compression
func TestEncodeFile4_NoCompression(t *testing.T) {
	// Open file
	file, err := os.Open("tests/kdbx4/example-nocompression.kdbx")
	if err != nil {
		t.Fatalf("Failed to open keepass file: %s", err)
	}
	defer file.Close()

	// Decode database
	db := NewDatabase()
	db.Credentials = NewPasswordCredentials("abcdefg12345678")
	err = NewDecoder(file).Decode(db)
	if err != nil {
		t.Fatalf("Failed to decode file: %s", err)
	}

	// Unlock entries
	err = db.UnlockProtectedEntries()
	if err != nil {
		t.Fatalf("Problem unlocking entries. %s", err)
	}

	//
	// Test encode system on opened database
	//
	f, err := os.Create("tests/kdbx4/tmp.kdbx")
	if err != nil {
		t.Fatalf("Failed to open file for writing: %s", err)
	}

	// Change the value of an entry element to see if the change stays after decoding
	db.Content.Root.Groups[0].Groups[0].Entries[0].Get("URL").Value.Content = urlValue

	// Lock entries
	err = db.LockProtectedEntries()
	if err != nil {
		t.Fatalf("Problem locking entries. %s", err)
	}

	// Test encoding
	enc := NewEncoder(f)
	err = enc.Encode(db)
	if err != nil {
		t.Fatalf("Failed to encode file: %s", err)
	}

	// Open the new database
	tmpfile, err := os.Open("tests/kdbx4/tmp.kdbx")
	if err != nil {
		t.Fatalf("Failed to open keepass file: %s", err)
	}
	defer tmpfile.Close()

	// Decode the new database
	db = NewDatabase()
	db.Credentials = NewPasswordCredentials("abcdefg12345678")
	err = NewDecoder(tmpfile).Decode(db)
	if err != nil {
		t.Fatalf("Failed to decode temporary file: %s", err)
	}

	// Unlock entries
	err = db.UnlockProtectedEntries()
	if err != nil {
		t.Fatalf("Problem unlocking entries. %s", err)
	}

	// Test password matching
	pw := db.Content.Root.Groups[0].Groups[0].Entries[0].GetPassword()
	if pw != password {
		t.Fatalf(
			"Failed to decode password: should be 'Password' not '%s'",
			pw,
		)
	}

	// Test new value matching
	url := db.Content.Root.Groups[0].Groups[0].Entries[0].GetContent("URL")
	if url != urlValue {
		t.Fatalf(
			"Failed to decode url: should be 'http://github.com' not '%s'",
			url,
		)
	}
}

// Create a brand new kdbx file using only the library
func TestCreateNewFile(t *testing.T) {
	newdb := NewDatabase()

	if newdb.Content.Root.Groups[0].Entries[0].GetTitle() != "Sample Entry" {
		t.Fatalf(
			"NewRootData() seemed to not work, title should be 'Sample Entry', was %s",
			newdb.Content.Root.Groups[0].Entries[0].GetTitle(),
		)
	}

	newdb.Credentials = NewPasswordCredentials("password")

	err := newdb.LockProtectedEntries()
	if err != nil {
		t.Fatalf("Problem locking entries. %s", err)
	}

	newfile, err := os.Create("tests/new.kdbx")
	if err != nil {
		t.Fatal(err)
	}
	newencoder := NewEncoder(newfile)
	err = newencoder.Encode(newdb)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("Please open example/new.kdbx with keepass2 to verify that it works")

	// Test decode of the new file
	tmpfile, err := os.Open("tests/new.kdbx")
	if err != nil {
		t.Fatalf("Failed to open new keepass file: %s", err)
	}
	defer tmpfile.Close()

	// Decode the new database
	newdb = NewDatabase()
	newdb.Credentials = NewPasswordCredentials("password")
	err = NewDecoder(tmpfile).Decode(newdb)
	if err != nil {
		t.Fatalf("Failed to decode new keepass file: %s", err)
	}

	// Unlock entries
	err = newdb.UnlockProtectedEntries()
	if err != nil {
		t.Fatalf("Problem unlocking entries. %s", err)
	}

	// Test title matching
	if newdb.Content.Root.Groups[0].Entries[0].GetTitle() != "Sample Entry" {
		t.Fatalf(
			"Decoding seemed to not work, title should be 'Sample Entry', was %s",
			newdb.Content.Root.Groups[0].Entries[0].GetTitle(),
		)
	}
}

// TestEncodeCompressesBase64Binaries checks that a KDBX v3.1 file with an
// incompressible attachment does not grow by the overhead of base64.
func TestEncodeCompressesBase64Binaries(t *testing.T) {
	content := make([]byte, 1<<20)
	if _, err := rand.New(rand.NewSource(1)).Read(content); err != nil {
		t.Fatalf("Failed to create content: %v", err)
	}

	db := NewDatabase(WithDatabaseKDBXVersion3())
	db.Credentials = NewPasswordCredentials("password")
	binary := db.AddBinary(content)
	if binary == nil {
		t.Fatal("Failed to add binary")
	}
	entry := NewEntry()
	entry.Binaries = append(entry.Binaries, binary.CreateReference("random.bin"))
	db.Content.Root.Groups[0].Entries = append(db.Content.Root.Groups[0].Entries, entry)

	var file bytes.Buffer
	if err := NewEncoder(&file).Encode(db); err != nil {
		t.Fatalf("Failed to encode database: %v", err)
	}
	if limit := len(content) * 110 / 100; file.Len() > limit {
		t.Errorf("Expected at most %d bytes, received %d", limit, file.Len())
	}

	decoded := NewDatabase()
	decoded.Credentials = NewPasswordCredentials("password")
	if err := NewDecoder(&file).Decode(decoded); err != nil {
		t.Fatalf("Failed to decode database: %v", err)
	}
	found := decoded.FindBinary(binary.ID)
	if found == nil {
		t.Fatal("Binary is missing")
	}
	received, err := found.GetContentBytes()
	if err != nil {
		t.Fatalf("Failed to get content: %v", err)
	}
	if !bytes.Equal(received, content) {
		t.Error("Content of the binary changed")
	}
}
