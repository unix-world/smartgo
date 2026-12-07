
// GO Lang :: SmartGo/Crypto/Signify :: Smart.Go.Framework
// (c) 2025-present unix-world.org
// r.20251205.2358 :: STABLE

package signify

// signify: cryptographically sign and verify files
// compliant with OpenBSD's signify utility standards
// License: BSD
// based on: github.com/ebfe/signify
// refactored and modernized by unix-world.org

// modified by unixman: make it signify nopassphrase compatible

import (
	"errors"
	"fmt"

	"strings"
	"bytes"

	"io"
	"bufio"

	"encoding/base64"
	"encoding/binary"

	"crypto/subtle"
	"crypto/sha512"

	ed25519 "github.com/unix-world/smartgo/crypto/eddsa/ed25519"

	bcrypt_pbkdf "github.com/unix-world/smartgo/crypto/bcrypt-pbkdf"
)

const (
	CommentHdr       string = "untrusted comment: "
	defaultKDFRounds int    = 42
)

var (
	algoEd     = [2]byte{'E', 'd'}
	algoBcrypt = [2]byte{'B', 'K'}
)


//-----


type PrivateKey struct {
	Bytes       [ed25519.PrivateKeySize]byte
	Fingerprint [8]byte
}

type PublicKey struct {
	Bytes       [ed25519.PublicKeySize]byte
	Fingerprint [8]byte
}

type Signature struct {
	Bytes       [ed25519.SignatureSize]byte
	Fingerprint [8]byte
}

type rawEncryptedKey struct {
	PKAlgo       [2]byte
	KDFAlgo      [2]byte
	KDFRounds    uint32
	Salt         [16]byte
	Checksum     [8]byte
	Fingerprint  [8]byte
	EncryptedKey [ed25519.PrivateKeySize]byte
}

type rawPublicKey struct {
	PKAlgo      [2]byte
	Fingerprint [8]byte
	PublicKey   [ed25519.PublicKeySize]byte
}

type rawSignature struct {
	PKAlgo      [2]byte
	Fingerprint [8]byte
	Signature   [ed25519.SignatureSize]byte
}


//-----


func Sign(priv *PrivateKey, msg []byte) *Signature {
	var sig = Signature{Fingerprint: priv.Fingerprint}

	s := ed25519.Sign(ed25519.PrivateKey(priv.Bytes[:]), msg)
	copy(sig.Bytes[:], s)

	return &sig
}


func Verify(pub *PublicKey, msg []byte, sig *Signature) bool {
	return ed25519.Verify(pub.Bytes[:], msg, sig.Bytes[:])
}


//-----


func GenerateKey(rand io.Reader) (*PublicKey, *PrivateKey, error) {
	var fp [8]byte

	pubb, privb, err := ed25519.GenerateKey(rand)
	if err != nil {
		return nil, nil, err
	}

	_, err = io.ReadFull(rand, fp[:])
	if err != nil {
		return nil, nil, err
	}

	pub := PublicKey{Fingerprint: fp}
	priv := PrivateKey{Fingerprint: fp}

	copy(pub.Bytes[:], pubb)
	copy(priv.Bytes[:], privb)

	return &pub, &priv, nil
}


//-----


func ReadData(data []byte) (comment string, content []byte, err error) { // added by unixman
	res := bytes.NewBuffer(data)
	return ReadFile(res)
}


func WriteData(comment string, content []byte) ([]byte, error) { // added by unixman
	res := bytes.Buffer{}
	err := WriteFile(&res, comment, content)
	if(err != nil) {
		return nil, err
	}
	return res.Bytes(), nil
}


//-----


func ReadFile(r io.Reader) (comment string, content []byte, err error) {
	sc := bufio.NewScanner(r)

	if !sc.Scan() {
		return "", nil, fmt.Errorf("signify: read error %s", sc.Err())
	}
	comment = sc.Text()
	if !strings.HasPrefix(comment, CommentHdr) {
		return "", nil, errors.New("signify: missing header")
	}
	comment = comment[len(CommentHdr):]

	if !sc.Scan() {
		return "", nil, fmt.Errorf("signify: read error %s", sc.Err())
	}
	content, err = base64.StdEncoding.DecodeString(sc.Text())

	return
}


func WriteFile(w io.Writer, comment string, content []byte) error {
	b64 := base64.StdEncoding.EncodeToString(content)
	_, err := fmt.Fprintf(w, "%s%s\n%s\n", CommentHdr, comment, b64)
	return err
}


//-----


func parseRawEncryptedKey(data []byte) (*rawEncryptedKey, error) {
	var ek rawEncryptedKey
	if err := binary.Read(bytes.NewReader(data), binary.BigEndian, &ek); err != nil {
		return nil, err
	}
	return &ek, nil
}


func marshalRawEncryptedKey(rek *rawEncryptedKey) []byte {
	var wbuf bytes.Buffer
	binary.Write(&wbuf, binary.BigEndian, rek)
	return wbuf.Bytes()
}


func parseRawPublicKey(data []byte) (*rawPublicKey, error) {
	var pub rawPublicKey
	if err := binary.Read(bytes.NewReader(data), binary.BigEndian, &pub); err != nil {
		return nil, err
	}
	return &pub, nil
}


func marshalRawPublicKey(rpub *rawPublicKey) []byte {
	var wbuf bytes.Buffer
	binary.Write(&wbuf, binary.BigEndian, rpub)
	return wbuf.Bytes()
}


func parseRawSignature(data []byte) (*rawSignature, error) {
	var sig rawSignature
	if err := binary.Read(bytes.NewReader(data), binary.BigEndian, &sig); err != nil {
		return nil, err
	}
	return &sig, nil
}


func marshalRawSignature(rsig *rawSignature) []byte {
	var wbuf bytes.Buffer
	binary.Write(&wbuf, binary.BigEndian, rsig)
	return wbuf.Bytes()
}


func decryptPrivateKey(rek *rawEncryptedKey, passphrase []byte) (*PrivateKey, error) {
	var priv PrivateKey
	var xorkey []byte

	if rek.KDFRounds != 0 {
		var errK error
		//-- fix
	//	xorkey, errK = bcrypt_pbkdf.Key(passphrase, rek.Salt[:], int(rek.KDFRounds), ed25519.PrivateKeySize)
		xorkey, errK = bcrypt_pbkdf.KeyAllowEmptyPass(passphrase, rek.Salt[:], int(rek.KDFRounds), ed25519.PrivateKeySize) // fix by unixman: make it signify nopassphrase compatible
		//-- #fix
		if(errK != nil) {
			return nil, errK
		}
	} else {
		xorkey = make([]byte, ed25519.PrivateKeySize)
	}

	for i := range priv.Bytes {
		priv.Bytes[i] = rek.EncryptedKey[i] ^ xorkey[i]
	}

	privcs := checksum(priv.Bytes[:])
	if subtle.ConstantTimeCompare(privcs[:], rek.Checksum[:]) != 1 {
		return nil, errors.New("signify: invalid passphrase")
	}

	priv.Fingerprint = rek.Fingerprint

	return &priv, nil
}


func encryptPrivateKey(priv *PrivateKey, rand io.Reader, passphrase []byte, rounds int) (*rawEncryptedKey, error) {
	var rke rawEncryptedKey

	if rounds < 0 {
		rounds = defaultKDFRounds
	}
	//-- fix by unixman: make it signify nopassphrase compatible
//	if len(passphrase) == 0 {
//		rounds = 0
//	}
	//-- #fix

	rke.PKAlgo = algoEd
	rke.KDFAlgo = algoBcrypt
	rke.KDFRounds = uint32(rounds)
	if _, err := io.ReadFull(rand, rke.Salt[:]); err != nil {
		return nil, err
	}
	rke.Checksum = checksum(priv.Bytes[:])
	rke.Fingerprint = priv.Fingerprint

	//-- fix
//	xorkey, errK := bcrypt_pbkdf.Key(passphrase, rke.Salt[:], rounds, ed25519.PrivateKeySize)
	xorkey, errK := bcrypt_pbkdf.KeyAllowEmptyPass(passphrase, rke.Salt[:], rounds, ed25519.PrivateKeySize) // fix by unixman: make it signify nopassphrase compatible
	//-- #fix
	if(errK != nil) {
		return nil, errK
	}
	for i := range rke.EncryptedKey {
		rke.EncryptedKey[i] = priv.Bytes[i] ^ xorkey[i]
	}

	return &rke, nil
}


func ParsePrivateKey(data, passphrase []byte) (*PrivateKey, error) {
	if !bytes.Equal(algoEd[:], data[:2]) {
		return nil, errors.New("signify: unknown private key algorithm")
	}
	if !bytes.Equal(algoBcrypt[:], data[2:4]) {
		return nil, errors.New("signify: unknown kdf algorithm")
	}

	rek, err := parseRawEncryptedKey(data)
	if err != nil {
		return nil, err
	}

	return decryptPrivateKey(rek, passphrase)
}


func MarshalPrivateKey(priv *PrivateKey, rand io.Reader, passphrase []byte, rounds int) ([]byte, error) {
	rek, err := encryptPrivateKey(priv, rand, passphrase, rounds)
	if err != nil {
		return nil, err
	}
	return marshalRawEncryptedKey(rek), nil
}


func ParsePublicKey(data []byte) (*PublicKey, error) {
	if !bytes.Equal(algoEd[:], data[:2]) {
		return nil, errors.New("signify: unknown public key algorithm")
	}

	rpk, err := parseRawPublicKey(data)
	if err != nil {
		return nil, err
	}

	pk := PublicKey{
		Bytes:       rpk.PublicKey,
		Fingerprint: rpk.Fingerprint,
	}
	return &pk, nil
}


func MarshalPublicKey(pub *PublicKey) []byte {
	return marshalRawPublicKey(&rawPublicKey{
		PKAlgo:      algoEd,
		PublicKey:   pub.Bytes,
		Fingerprint: pub.Fingerprint,
	})
}


func ParseSignature(data []byte) (*Signature, error) {
	if !bytes.Equal(algoEd[:], data[:2]) {
		return nil, errors.New("signify: unknown signature algorithm")
	}

	rs, err := parseRawSignature(data)
	if err != nil {
		return nil, err
	}

	sig := Signature{
		Bytes:       rs.Signature,
		Fingerprint: rs.Fingerprint,
	}
	return &sig, nil
}


func MarshalSignature(sig *Signature) []byte {
	return marshalRawSignature(&rawSignature{
		PKAlgo:      algoEd,
		Signature:   sig.Bytes,
		Fingerprint: sig.Fingerprint,
	})
}


//-----


func checksum(d []byte) [8]byte {
	var chk [8]byte
	sha := sha512.New()
	sha.Write(d)
	copy(chk[:], sha.Sum(nil))
	return chk
}


//-----


// #end
