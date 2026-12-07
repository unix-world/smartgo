
// GO Lang :: SmartGo :: Smart.Go.Framework
// (c) 2020-present unix-world.org
// r.20261207.2358 :: STABLE
// [ CRYPTO / EDDSA ]

// REQUIRE: go 1.24 or later
package smartgo

import (
	"bytes"
	"io"

	cryptorand "crypto/rand"

	"github.com/unix-world/smartgo/crypto/pki"
	"github.com/unix-world/smartgo/crypto/pkie"

	"github.com/unix-world/smartgo/crypto/eddsa/ed25519"
	"github.com/unix-world/smartgo/crypto/eddsa/edx25519"

	"github.com/unix-world/smartgo/crypto/eddsa/ed448"
	"github.com/unix-world/smartgo/crypto/eddsa/edx448"
)


//-----

const (
	EdDsaErrInvalidSignature string = "EdDSA Signature is Invalid, Verification Failed, does Not Match Data"

	EdDsa2SeedSize uint8 = 32
	EdDsa4SeedSize uint8 = 57
)

//----- ed25519


func Ed25519PEMEncodePubKey(pubKeyB64 string) (string, error) { // pubKeyPEM, err
	//--
	defer PanicHandler()
	//--
	pubKeyB64 = StrTrimWhitespaces(pubKeyB64)
	if(pubKeyB64 == "") {
		return "", NewError("B64 Public Key is Empty")
	} //end if
	//--
	scheme := ed25519.Scheme()
	//--
	rawBytes, err := eddsaPEMEncodePubKey(scheme.Oid(), scheme.Name(), Base64BytDecode([]byte(pubKeyB64)))
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawBytes) <= 0) {
		return "", NewError("Encoded Public Key is Empty")
	} //end if
	//--
	pubKeyPEM := StrTrimWhitespaces(string(rawBytes))
	if(pubKeyPEM == "") {
		return "", NewError("B64 Encoded Public Key is Empty")
	} //end if
	//--
	return pubKeyPEM, nil
	//--
} //END FUNCTION


func Ed25519PEMEncodePrivKey(privKeyB64 string, password []byte) (string, error) { // privKeyPEM, err
	//--
	defer PanicHandler()
	//--
	privKeyB64 = StrTrimWhitespaces(privKeyB64)
	if(privKeyB64 == "") {
		return "", NewError("B64 Private Key is Empty")
	} //end if
	sk := Base64BytDecode([]byte(privKeyB64))
	if(len(sk) <= 0) {
		return "", NewError("Private Key is Empty")
	} //end if
	//--
	scheme := ed25519.Scheme()
	edPK := ed25519.GetPrivateKeyFromBytes(sk)
	privKeySeed := edPK.Seed()
	edPubK := ed25519.GetPublicKeyFromPrivateKey(edPK)
	pubK := ed25519.GetPublicKeyToBytes(edPubK)
	//--
	rawBytes, err := eddsaPEMEncodePrivKey(scheme.Oid(), scheme.Name(), pubK, privKeySeed, password)
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawBytes) <= 0) {
		return "", NewError("Encoded Private Key is Empty")
	} //end if
	//--
	privKeyPEM := StrTrimWhitespaces(string(rawBytes))
	if(privKeyPEM == "") {
		return "", NewError("B64 Encoded Private Key is Empty")
	} //end if
	//--
	return privKeyPEM, nil
	//--
} //END FUNCTION



func Ed25519PEMDecodePubKey(pubKeyPEM string) (string, error) { // pubKeyB64, err
	//--
	defer PanicHandler()
	//--
	scheme := ed25519.Scheme()
	//--
	rawBytes, err := eddsaPEMDecodePubKey(scheme.Oid(), []byte(pubKeyPEM))
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawBytes) <= 0) {
		return "", NewError("Decoded Public Key is Empty")
	} //end if
	//--
	privKeyB64 := StrTrimWhitespaces(string(Base64BytEncode(rawBytes)))
	if(privKeyB64 == "") {
		return "", NewError("B64 Encoded Private Key is Empty")
	} //end if
	//--
	return privKeyB64, nil
	//--
} //END FUNCTION


func Ed25519PEMDecodePrivKey(privKeyPEM string, password []byte) (string, error) { // privKeyB64, err
	//--
	defer PanicHandler()
	//--
	scheme := ed25519.Scheme()
	//--
	rawSeedPriv, err := eddsaPEMDecodePrivKey(scheme.Oid(), []byte(privKeyPEM), password)
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawSeedPriv) <= 0) {
		return "", NewError("Decoded Private Seed Key is Empty")
	} //end if
	//--
	edPrivKey := ed25519.NewKeyFromSeed(rawSeedPriv)
	if(edPrivKey == nil) {
		return "", NewError("PKCS8 Decoded Private Key is Null")
	} //end if
	rawPrivKey := ed25519.GetPrivateKeyToBytes(edPrivKey)
	if(len(rawPrivKey) <= 0) {
		return "", NewError("PKCS8 Decoded Private Key is Empty")
	} //end if
	//--
	privKeyB64 := StrTrimWhitespaces(string(Base64BytEncode(rawPrivKey)))
	if(privKeyB64 == "") {
		return "", NewError("B64 Encoded Private Key is Empty")
	} //end if
	//--
	return privKeyB64, nil
	//--
} //END FUNCTION


func Ed25519NewKeyPair(secretSeed []byte) (string, string, error) { // pubKeyB64, privKeyB64, err
	//--
	// if secret is Null will use a random secret ; if non-Null will use the secret as the seed, as in PHP
	//--
	defer PanicHandler()
	//--
	var randOrSeedReader io.Reader
	//--
	if(BytesEmpty(secretSeed)) { // random secret
		randOrSeedReader = cryptorand.Reader
	} else { // seeded secret
		if(len(secretSeed) != 32) {
			return "", "", NewError("Secret must be exact 32 bytes")
		} //end if
		randOrSeedReader = bytes.NewReader(secretSeed)
	} //end if
	//--
	if(randOrSeedReader == nil) {
		return "", "", NewError("IO Reader is Null")
	} //end if
	//--
	pubKey, privKey, err := ed25519.GenerateKey(randOrSeedReader)
	if(err != nil) {
		return "", "", NewError("Generate Key Failed: " + err.Error())
	} //end if
	//--
	var privateKey string = string(privKey) // plain, not password protected !
	var publicKey  string = string(pubKey)
	if(privateKey == "") {
		return "", "", NewError("Generate Key Failed, Private Key is Empty")
	} //end if
	if(publicKey == "") {
		return "", "", NewError("Generate Key Failed, Public Key is Empty")
	} //end if
	//--
	privateKey = StrTrimWhitespaces(Base64Encode(privateKey))
	publicKey  = StrTrimWhitespaces(Base64Encode(publicKey))
	if(privateKey == "") {
		return "", "", NewError("B64 Encoding Failed, Private Key is Empty")
	} //end if
	if(publicKey == "") {
		return "", "", NewError("B64 Encoding Failed, Public Key is Empty")
	} //end if
	//--
	return publicKey, privateKey, nil
	//--
} //END FUNCTION


func Ed25519Verify(pubKeyB64 []byte, sigDataB64 []byte, dataToCheck []byte) error {
	//--
	defer PanicHandler()
	//--
	pubKeyB64 = BytTrimWhitespaces(pubKeyB64)
	if(BytesEmpty(pubKeyB64)) {
		return NewError("B64 Public Key is Empty, Null")
	} //end if
	//--
	var pubKeyRaw []byte = Base64BytDecode(pubKeyB64)
	if(BytesEmpty(pubKeyRaw)) {
		return NewError("Public Key B64 Decode Failed, Null")
	} //end if
	//--
	sigDataB64 = BytTrimWhitespaces(sigDataB64)
	if(BytesEmpty(sigDataB64)) {
		return NewError("B64 Signature is Empty, Null")
	} //end if
	//--
	var sigDataRaw []byte = Base64BytDecode(sigDataB64)
	if(BytesEmpty(sigDataRaw)) {
		return NewError("Signature B64 Decode Failed, Null")
	} //end if
	//--
	if(BytesEmpty(dataToCheck)) {
		return NewError("Message Data is Empty, Null")
	} //end if
	//--
	if(ed25519.Verify(pubKeyRaw[:], dataToCheck, sigDataRaw[:]) != true) {
		return NewError(EdDsaErrInvalidSignature)
	} //end if
	//--
	return nil // Signature Verified
	//--
} //END FUNCTION


func Ed25519Sign(privKeyB64 []byte, pubKeyB64 []byte, dataToSign []byte) (error, string) {
	//--
	defer PanicHandler()
	//--
	privKeyB64 = BytTrimWhitespaces(privKeyB64)
	if(BytesEmpty(privKeyB64)) {
		return NewError("B64 Private Key is Empty, Null"), ""
	} //end if
	//--
	var privKeyRaw []byte = Base64BytDecode(privKeyB64)
	if(BytesEmpty(privKeyRaw)) {
		return NewError("Private Key B64 Decode Failed, Null"), ""
	} //end if
	//--
	pubKeyB64 = BytTrimWhitespaces(pubKeyB64)
	if(BytesEmpty(pubKeyB64)) {
		return NewError("B64 Public Key is Empty, Null"), ""
	} //end if
	//--
	var pubKeyRaw []byte = Base64BytDecode(pubKeyB64)
	if(BytesEmpty(pubKeyRaw)) {
		return NewError("Public Key B64 Decode Failed, Null"), ""
	} //end if
	//--
	if(BytesEmpty(dataToSign)) {
		return nil, ""
	} //end if
	//--
	sigData := ed25519.Sign(privKeyRaw[:], dataToSign)
	if(BytesEmpty(sigData)) {
		return NewError("Sign Failed, Null"), ""
	} //end if
	sigData = BytTrimWhitespaces(Base64BytEncode(sigData))
	if(BytesEmpty(sigData)) {
		return NewError("Sign Failed, Null"), ""
	} //end if
	//--
	errVfy := Ed25519Verify(pubKeyB64, sigData, dataToSign)
	if(errVfy != nil) {
		return NewError("Sign Verification Failed: " + errVfy.Error()), ""
	} //end if
	//--
	return nil, string(sigData)
	//--
} //END FUNCTION


//----- edx25519


func Edx25519PEMEncodePubKey(pubKeyB64 string) (string, error) { // pubKeyPEM, err
	//--
	defer PanicHandler()
	//--
	pubKeyB64 = StrTrimWhitespaces(pubKeyB64)
	if(pubKeyB64 == "") {
		return "", NewError("B64 Public Key is Empty")
	} //end if
	//--
	scheme := edx25519.Scheme()
	//--
	rawBytes, err := eddsaPEMEncodePubKey(scheme.Oid(), scheme.Name(), Base64BytDecode([]byte(pubKeyB64)))
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawBytes) <= 0) {
		return "", NewError("Encoded Public Key is Empty")
	} //end if
	//--
	pubKeyPEM := StrTrimWhitespaces(string(rawBytes))
	if(pubKeyPEM == "") {
		return "", NewError("B64 Encoded Public Key is Empty")
	} //end if
	//--
	return pubKeyPEM, nil
	//--
} //END FUNCTION


func Edx25519PEMEncodePrivKey(privKeyB64 string, password []byte) (string, error) { // privKeyPEM, err
	//--
	defer PanicHandler()
	//--
	privKeyB64 = StrTrimWhitespaces(privKeyB64)
	if(privKeyB64 == "") {
		return "", NewError("B64 Private Key is Empty")
	} //end if
	sk := Base64BytDecode([]byte(privKeyB64))
	if(len(sk) <= 0) {
		return "", NewError("Private Key is Empty")
	} //end if
	//--
	scheme := edx25519.Scheme()
	edPK := edx25519.GetPrivateKeyFromBytes(sk)
	privKeySeed := edPK.Seed()
	edPubK := edx25519.GetPublicKeyFromPrivateKey(edPK)
	pubK := edx25519.GetPublicKeyToBytes(edPubK)
	//--
	rawBytes, err := eddsaPEMEncodePrivKey(scheme.Oid(), scheme.Name(), pubK, privKeySeed, password)
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawBytes) <= 0) {
		return "", NewError("Encoded Private Key is Empty")
	} //end if
	//--
	privKeyPEM := StrTrimWhitespaces(string(rawBytes))
	if(privKeyPEM == "") {
		return "", NewError("B64 Encoded Private Key is Empty")
	} //end if
	//--
	return privKeyPEM, nil
	//--
} //END FUNCTION



func Edx25519PEMDecodePubKey(pubKeyPEM string) (string, error) { // pubKeyB64, err
	//--
	defer PanicHandler()
	//--
	scheme := edx25519.Scheme()
	//--
	rawBytes, err := eddsaPEMDecodePubKey(scheme.Oid(), []byte(pubKeyPEM))
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawBytes) <= 0) {
		return "", NewError("Decoded Public Key is Empty")
	} //end if
	//--
	privKeyB64 := StrTrimWhitespaces(string(Base64BytEncode(rawBytes)))
	if(privKeyB64 == "") {
		return "", NewError("B64 Encoded Private Key is Empty")
	} //end if
	//--
	return privKeyB64, nil
	//--
} //END FUNCTION


func Edx25519PEMDecodePrivKey(privKeyPEM string, password []byte) (string, error) { // privKeyB64, err
	//--
	defer PanicHandler()
	//--
	scheme := edx25519.Scheme()
	//--
	rawSeedPriv, err := eddsaPEMDecodePrivKey(scheme.Oid(), []byte(privKeyPEM), password)
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawSeedPriv) <= 0) {
		return "", NewError("Decoded Private Seed Key is Empty")
	} //end if
	//--
	edPrivKey := edx25519.NewKeyFromSeed(rawSeedPriv)
	if(edPrivKey == nil) {
		return "", NewError("PKCS8 Decoded Private Key is Null")
	} //end if
	rawPrivKey := edx25519.GetPrivateKeyToBytes(edPrivKey)
	if(len(rawPrivKey) <= 0) {
		return "", NewError("PKCS8 Decoded Private Key is Empty")
	} //end if
	//--
	privKeyB64 := StrTrimWhitespaces(string(Base64BytEncode(rawPrivKey)))
	if(privKeyB64 == "") {
		return "", NewError("B64 Encoded Private Key is Empty")
	} //end if
	//--
	return privKeyB64, nil
	//--
} //END FUNCTION


func Edx25519NewKeyPair(secretSeed []byte) (string, string, error) { // pubKeyB64, privKeyB64, err
	//--
	// if secret is Null will use a random secret ; if non-Null will use the secret as the seed, as in PHP
	//--
	defer PanicHandler()
	//--
	var randOrSeedReader io.Reader
	//--
	if(BytesEmpty(secretSeed)) { // random secret
		randOrSeedReader = cryptorand.Reader
	} else { // seeded secret
		if(len(secretSeed) != 32) {
			return "", "", NewError("Secret must be exact 32 bytes")
		} //end if
		randOrSeedReader = bytes.NewReader(secretSeed)
	} //end if
	//--
	if(randOrSeedReader == nil) {
		return "", "", NewError("IO Reader is Null")
	} //end if
	//--
	pubKey, privKey, err := edx25519.GenerateKey(randOrSeedReader)
	if(err != nil) {
		return "", "", NewError("Generate Key Failed: " + err.Error())
	} //end if
	//--
	var privateKey string = string(privKey) // plain, not password protected !
	var publicKey  string = string(pubKey)
	if(privateKey == "") {
		return "", "", NewError("Generate Key Failed, Private Key is Empty")
	} //end if
	if(publicKey == "") {
		return "", "", NewError("Generate Key Failed, Public Key is Empty")
	} //end if
	//--
	privateKey = StrTrimWhitespaces(Base64Encode(privateKey))
	publicKey  = StrTrimWhitespaces(Base64Encode(publicKey))
	if(privateKey == "") {
		return "", "", NewError("B64 Encoding Failed, Private Key is Empty")
	} //end if
	if(publicKey == "") {
		return "", "", NewError("B64 Encoding Failed, Public Key is Empty")
	} //end if
	//--
	return publicKey, privateKey, nil
	//--
} //END FUNCTION


func Edx25519Verify(pubKeyB64 []byte, sigDataB64 []byte, dataToCheck []byte) error {
	//--
	defer PanicHandler()
	//--
	pubKeyB64 = BytTrimWhitespaces(pubKeyB64)
	if(BytesEmpty(pubKeyB64)) {
		return NewError("B64 Public Key is Empty, Null")
	} //end if
	//--
	var pubKeyRaw []byte = Base64BytDecode(pubKeyB64)
	if(BytesEmpty(pubKeyRaw)) {
		return NewError("Public Key B64 Decode Failed, Null")
	} //end if
	//--
	sigDataB64 = BytTrimWhitespaces(sigDataB64)
	if(BytesEmpty(sigDataB64)) {
		return NewError("B64 Signature is Empty, Null")
	} //end if
	//--
	var sigDataRaw []byte = Base64BytDecode(sigDataB64)
	if(BytesEmpty(sigDataRaw)) {
		return NewError("Signature B64 Decode Failed, Null")
	} //end if
	//--
	if(BytesEmpty(dataToCheck)) {
		return NewError("Message Data is Empty, Null")
	} //end if
	//--
	if(edx25519.Verify(pubKeyRaw[:], dataToCheck, sigDataRaw[:]) != true) {
		return NewError(EdDsaErrInvalidSignature)
	} //end if
	//--
	return nil // Signature Verified
	//--
} //END FUNCTION


func Edx25519Sign(privKeyB64 []byte, pubKeyB64 []byte, dataToSign []byte) (error, string) {
	//--
	defer PanicHandler()
	//--
	privKeyB64 = BytTrimWhitespaces(privKeyB64)
	if(BytesEmpty(privKeyB64)) {
		return NewError("B64 Private Key is Empty, Null"), ""
	} //end if
	//--
	var privKeyRaw []byte = Base64BytDecode(privKeyB64)
	if(BytesEmpty(privKeyRaw)) {
		return NewError("Private Key B64 Decode Failed, Null"), ""
	} //end if
	//--
	pubKeyB64 = BytTrimWhitespaces(pubKeyB64)
	if(BytesEmpty(pubKeyB64)) {
		return NewError("B64 Public Key is Empty, Null"), ""
	} //end if
	//--
	var pubKeyRaw []byte = Base64BytDecode(pubKeyB64)
	if(BytesEmpty(pubKeyRaw)) {
		return NewError("Public Key B64 Decode Failed, Null"), ""
	} //end if
	//--
	if(BytesEmpty(dataToSign)) {
		return nil, ""
	} //end if
	//--
	sigData := edx25519.Sign(privKeyRaw[:], dataToSign)
	if(BytesEmpty(sigData)) {
		return NewError("Sign Failed, Null"), ""
	} //end if
	sigData = BytTrimWhitespaces(Base64BytEncode(sigData))
	if(BytesEmpty(sigData)) {
		return NewError("Sign Failed, Null"), ""
	} //end if
	//--
	errVfy := Edx25519Verify(pubKeyB64, sigData, dataToSign)
	if(errVfy != nil) {
		return NewError("Sign Verification Failed: " + errVfy.Error()), ""
	} //end if
	//--
	return nil, string(sigData)
	//--
} //END FUNCTION


//----- ed448


func Ed448PEMEncodePubKey(pubKeyB64 string) (string, error) { // pubKeyPEM, err
	//--
	defer PanicHandler()
	//--
	pubKeyB64 = StrTrimWhitespaces(pubKeyB64)
	if(pubKeyB64 == "") {
		return "", NewError("B64 Public Key is Empty")
	} //end if
	//--
	scheme := ed448.Scheme()
	//--
	rawBytes, err := eddsaPEMEncodePubKey(scheme.Oid(), scheme.Name(), Base64BytDecode([]byte(pubKeyB64)))
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawBytes) <= 0) {
		return "", NewError("Encoded Public Key is Empty")
	} //end if
	//--
	pubKeyPEM := StrTrimWhitespaces(string(rawBytes))
	if(pubKeyPEM == "") {
		return "", NewError("B64 Encoded Public Key is Empty")
	} //end if
	//--
	return pubKeyPEM, nil
	//--
} //END FUNCTION


func Ed448PEMEncodePrivKey(privKeyB64 string, password []byte) (string, error) { // privKeyPEM, err
	//--
	defer PanicHandler()
	//--
	privKeyB64 = StrTrimWhitespaces(privKeyB64)
	if(privKeyB64 == "") {
		return "", NewError("B64 Private Key is Empty")
	} //end if
	sk := Base64BytDecode([]byte(privKeyB64))
	if(len(sk) <= 0) {
		return "", NewError("Private Key is Empty")
	} //end if
	//--
	scheme := ed448.Scheme()
	edPK := ed448.GetPrivateKeyFromBytes(sk)
	privKeySeed := edPK.Seed()
	edPubK := ed448.GetPublicKeyFromPrivateKey(edPK)
	pubK := ed448.GetPublicKeyToBytes(edPubK)
	//--
	rawBytes, err := eddsaPEMEncodePrivKey(scheme.Oid(), scheme.Name(), pubK, privKeySeed, password)
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawBytes) <= 0) {
		return "", NewError("Encoded Private Key is Empty")
	} //end if
	//--
	privKeyPEM := StrTrimWhitespaces(string(rawBytes))
	if(privKeyPEM == "") {
		return "", NewError("B64 Encoded Private Key is Empty")
	} //end if
	//--
	return privKeyPEM, nil
	//--
} //END FUNCTION



func Ed448PEMDecodePubKey(pubKeyPEM string) (string, error) { // pubKeyB64, err
	//--
	defer PanicHandler()
	//--
	scheme := ed448.Scheme()
	//--
	rawBytes, err := eddsaPEMDecodePubKey(scheme.Oid(), []byte(pubKeyPEM))
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawBytes) <= 0) {
		return "", NewError("Decoded Public Key is Empty")
	} //end if
	//--
	privKeyB64 := StrTrimWhitespaces(string(Base64BytEncode(rawBytes)))
	if(privKeyB64 == "") {
		return "", NewError("B64 Encoded Private Key is Empty")
	} //end if
	//--
	return privKeyB64, nil
	//--
} //END FUNCTION


func Ed448PEMDecodePrivKey(privKeyPEM string, password []byte) (string, error) { // privKeyB64, err
	//--
	defer PanicHandler()
	//--
	scheme := ed448.Scheme()
	//--
	rawSeedPriv, err := eddsaPEMDecodePrivKey(scheme.Oid(), []byte(privKeyPEM), password)
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawSeedPriv) <= 0) {
		return "", NewError("Decoded Private Seed Key is Empty")
	} //end if
	//--
	edPrivKey := ed448.NewKeyFromSeed(rawSeedPriv)
	if(edPrivKey == nil) {
		return "", NewError("PKCS8 Decoded Private Key is Null")
	} //end if
	rawPrivKey := ed448.GetPrivateKeyToBytes(edPrivKey)
	if(len(rawPrivKey) <= 0) {
		return "", NewError("PKCS8 Decoded Private Key is Empty")
	} //end if
	//--
	privKeyB64 := StrTrimWhitespaces(string(Base64BytEncode(rawPrivKey)))
	if(privKeyB64 == "") {
		return "", NewError("B64 Encoded Private Key is Empty")
	} //end if
	//--
	return privKeyB64, nil
	//--
} //END FUNCTION


func Ed448NewKeyPair(secretSeed []byte) (string, string, error) { // pubKeyB64, privKeyB64, err
	//--
	// if secret is Null will use a random secret ; if non-Null will use the secret as the seed, as in PHP
	//--
	defer PanicHandler()
	//--
	var randOrSeedReader io.Reader
	//--
	if(BytesEmpty(secretSeed)) { // random secret
		randOrSeedReader = cryptorand.Reader
	} else { // seeded secret
		if(len(secretSeed) != 57) {
			return "", "", NewError("Secret must be exact 57 bytes")
		} //end if
		randOrSeedReader = bytes.NewReader(secretSeed)
	} //end if
	//--
	if(randOrSeedReader == nil) {
		return "", "", NewError("IO Reader is Null")
	} //end if
	//--
	pubKey, privKey, err := ed448.GenerateKey(randOrSeedReader)
	if(err != nil) {
		return "", "", NewError("Generate Key Failed: " + err.Error())
	} //end if
	//--
	var privateKey string = string(privKey) // plain, not password protected !
	var publicKey  string = string(pubKey)
	if(privateKey == "") {
		return "", "", NewError("Generate Key Failed, Private Key is Empty")
	} //end if
	if(publicKey == "") {
		return "", "", NewError("Generate Key Failed, Public Key is Empty")
	} //end if
	//--
	privateKey = StrTrimWhitespaces(Base64Encode(privateKey))
	publicKey  = StrTrimWhitespaces(Base64Encode(publicKey))
	if(privateKey == "") {
		return "", "", NewError("B64 Encoding Failed, Private Key is Empty")
	} //end if
	if(publicKey == "") {
		return "", "", NewError("B64 Encoding Failed, Public Key is Empty")
	} //end if
	//--
	return publicKey, privateKey, nil
	//--
} //END FUNCTION


func Ed448Verify(pubKeyB64 []byte, sigDataB64 []byte, dataToCheck []byte, collisionContext string) error {
	//--
	defer PanicHandler()
	//--
	// as standard the collisionContext is empty ; if non empty will be like a namespace separation ; max 255 characters
	//--
	if(len(collisionContext) > 255) { // sync with Ed448 ContextMaxSize
		return NewError("Collision Context can be max 255 characters")
	} //end if
	//--
	pubKeyB64 = BytTrimWhitespaces(pubKeyB64)
	if(BytesEmpty(pubKeyB64)) {
		return NewError("B64 Public Key is Empty, Null")
	} //end if
	//--
	var pubKeyRaw []byte = Base64BytDecode(pubKeyB64)
	if(BytesEmpty(pubKeyRaw)) {
		return NewError("Public Key B64 Decode Failed, Null")
	} //end if
	//--
	sigDataB64 = BytTrimWhitespaces(sigDataB64)
	if(BytesEmpty(sigDataB64)) {
		return NewError("B64 Signature is Empty, Null")
	} //end if
	//--
	var sigDataRaw []byte = Base64BytDecode(sigDataB64)
	if(BytesEmpty(sigDataRaw)) {
		return NewError("Signature B64 Decode Failed, Null")
	} //end if
	//--
	if(BytesEmpty(dataToCheck)) {
		return NewError("Message Data is Empty, Null")
	} //end if
	//--
	if(ed448.Verify(pubKeyRaw, dataToCheck, sigDataRaw[:], collisionContext) != true) {
		return NewError(EdDsaErrInvalidSignature)
	} //end if
	//--
	return nil // Signature Verified
	//--
} //END FUNCTION


func Ed448Sign(privKeyB64 []byte, pubKeyB64 []byte, dataToSign []byte, collisionContext string) (error, string) {
	//--
	defer PanicHandler()
	//--
	// as standard the collisionContext is empty ; if non empty will be like a namespace separation ; max 255 characters
	//--
	if(len(collisionContext) > 255) { // sync with Ed448 ContextMaxSize
		return NewError("Collision Context can be max 255 characters"), ""
	} //end if
	//--
	privKeyB64 = BytTrimWhitespaces(privKeyB64)
	if(BytesEmpty(privKeyB64)) {
		return NewError("B64 Private Key is Empty, Null"), ""
	} //end if
	//--
	var privKeyRaw []byte = Base64BytDecode(privKeyB64)
	if(BytesEmpty(privKeyRaw)) {
		return NewError("Private Key B64 Decode Failed, Null"), ""
	} //end if
	//--
	pubKeyB64 = BytTrimWhitespaces(pubKeyB64)
	if(BytesEmpty(pubKeyB64)) {
		return NewError("B64 Public Key is Empty, Null"), ""
	} //end if
	//--
	var pubKeyRaw []byte = Base64BytDecode(pubKeyB64)
	if(BytesEmpty(pubKeyRaw)) {
		return NewError("Public Key B64 Decode Failed, Null"), ""
	} //end if
	//--
	if(BytesEmpty(dataToSign)) {
		return nil, ""
	} //end if
	//--
	sigData := ed448.Sign(privKeyRaw, dataToSign, collisionContext)
	if(BytesEmpty(sigData)) {
		return NewError("Sign Failed, Null"), ""
	} //end if
	sigData = BytTrimWhitespaces(Base64BytEncode(sigData))
	if(BytesEmpty(sigData)) {
		return NewError("Sign Failed, Null"), ""
	} //end if
	//--
	errVfy := Ed448Verify(pubKeyB64, sigData, dataToSign, collisionContext)
	if(errVfy != nil) {
		return NewError("Sign Verification Failed: " + errVfy.Error()), ""
	} //end if
	//--
	return nil, string(sigData)
	//--
} //END FUNCTION


//----- edx448


func Edx448PEMEncodePubKey(pubKeyB64 string) (string, error) { // pubKeyPEM, err
	//--
	defer PanicHandler()
	//--
	pubKeyB64 = StrTrimWhitespaces(pubKeyB64)
	if(pubKeyB64 == "") {
		return "", NewError("B64 Public Key is Empty")
	} //end if
	//--
	scheme := edx448.Scheme()
	//--
	rawBytes, err := eddsaPEMEncodePubKey(scheme.Oid(), scheme.Name(), Base64BytDecode([]byte(pubKeyB64)))
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawBytes) <= 0) {
		return "", NewError("Encoded Public Key is Empty")
	} //end if
	//--
	pubKeyPEM := StrTrimWhitespaces(string(rawBytes))
	if(pubKeyPEM == "") {
		return "", NewError("B64 Encoded Public Key is Empty")
	} //end if
	//--
	return pubKeyPEM, nil
	//--
} //END FUNCTION


func Edx448PEMEncodePrivKey(privKeyB64 string, password []byte) (string, error) { // privKeyPEM, err
	//--
	defer PanicHandler()
	//--
	privKeyB64 = StrTrimWhitespaces(privKeyB64)
	if(privKeyB64 == "") {
		return "", NewError("B64 Private Key is Empty")
	} //end if
	sk := Base64BytDecode([]byte(privKeyB64))
	if(len(sk) <= 0) {
		return "", NewError("Private Key is Empty")
	} //end if
	//--
	scheme := edx448.Scheme()
	edPK := edx448.GetPrivateKeyFromBytes(sk)
	privKeySeed := edPK.Seed()
	edPubK := edx448.GetPublicKeyFromPrivateKey(edPK)
	pubK := edx448.GetPublicKeyToBytes(edPubK)
	//--
	rawBytes, err := eddsaPEMEncodePrivKey(scheme.Oid(), scheme.Name(), pubK, privKeySeed, password)
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawBytes) <= 0) {
		return "", NewError("Encoded Private Key is Empty")
	} //end if
	//--
	privKeyPEM := StrTrimWhitespaces(string(rawBytes))
	if(privKeyPEM == "") {
		return "", NewError("B64 Encoded Private Key is Empty")
	} //end if
	//--
	return privKeyPEM, nil
	//--
} //END FUNCTION



func Edx448PEMDecodePubKey(pubKeyPEM string) (string, error) { // pubKeyB64, err
	//--
	defer PanicHandler()
	//--
	scheme := edx448.Scheme()
	//--
	rawBytes, err := eddsaPEMDecodePubKey(scheme.Oid(), []byte(pubKeyPEM))
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawBytes) <= 0) {
		return "", NewError("Decoded Public Key is Empty")
	} //end if
	//--
	privKeyB64 := StrTrimWhitespaces(string(Base64BytEncode(rawBytes)))
	if(privKeyB64 == "") {
		return "", NewError("B64 Encoded Private Key is Empty")
	} //end if
	//--
	return privKeyB64, nil
	//--
} //END FUNCTION


func Edx448PEMDecodePrivKey(privKeyPEM string, password []byte) (string, error) { // privKeyB64, err
	//--
	defer PanicHandler()
	//--
	scheme := edx448.Scheme()
	//--
	rawSeedPriv, err := eddsaPEMDecodePrivKey(scheme.Oid(), []byte(privKeyPEM), password)
	if(err != nil) {
		return "", err
	} //end if
	if(len(rawSeedPriv) <= 0) {
		return "", NewError("Decoded Private Seed Key is Empty")
	} //end if
	//--
	edPrivKey := edx448.NewKeyFromSeed(rawSeedPriv)
	if(edPrivKey == nil) {
		return "", NewError("PKCS8 Decoded Private Key is Null")
	} //end if
	rawPrivKey := edx448.GetPrivateKeyToBytes(edPrivKey)
	if(len(rawPrivKey) <= 0) {
		return "", NewError("PKCS8 Decoded Private Key is Empty")
	} //end if
	//--
	privKeyB64 := StrTrimWhitespaces(string(Base64BytEncode(rawPrivKey)))
	if(privKeyB64 == "") {
		return "", NewError("B64 Encoded Private Key is Empty")
	} //end if
	//--
	return privKeyB64, nil
	//--
} //END FUNCTION


func Edx448NewKeyPair(secretSeed []byte) (string, string, error) { // pubKeyB64, privKeyB64, err
	//--
	// if secret is Null will use a random secret ; if non-Null will use the secret as the seed, as in PHP
	//--
	defer PanicHandler()
	//--
	var randOrSeedReader io.Reader
	//--
	if(BytesEmpty(secretSeed)) { // random secret
		randOrSeedReader = cryptorand.Reader
	} else { // seeded secret
		if(len(secretSeed) != 57) {
			return "", "", NewError("Secret must be exact 57 bytes")
		} //end if
		randOrSeedReader = bytes.NewReader(secretSeed)
	} //end if
	//--
	if(randOrSeedReader == nil) {
		return "", "", NewError("IO Reader is Null")
	} //end if
	//--
	pubKey, privKey, err := edx448.GenerateKey(randOrSeedReader)
	if(err != nil) {
		return "", "", NewError("Generate Key Failed: " + err.Error())
	} //end if
	//--
	var privateKey string = string(privKey) // plain, not password protected !
	var publicKey  string = string(pubKey)
	if(privateKey == "") {
		return "", "", NewError("Generate Key Failed, Private Key is Empty")
	} //end if
	if(publicKey == "") {
		return "", "", NewError("Generate Key Failed, Public Key is Empty")
	} //end if
	//--
	privateKey = StrTrimWhitespaces(Base64Encode(privateKey))
	publicKey  = StrTrimWhitespaces(Base64Encode(publicKey))
	if(privateKey == "") {
		return "", "", NewError("B64 Encoding Failed, Private Key is Empty")
	} //end if
	if(publicKey == "") {
		return "", "", NewError("B64 Encoding Failed, Public Key is Empty")
	} //end if
	//--
	return publicKey, privateKey, nil
	//--
} //END FUNCTION


func Edx448Verify(pubKeyB64 []byte, sigDataB64 []byte, dataToCheck []byte, collisionContext string) error {
	//--
	defer PanicHandler()
	//--
	// as standard the collisionContext is empty ; if non empty will be like a namespace separation ; max 255 characters
	//--
	if(len(collisionContext) > 255) { // sync with Edx448 ContextMaxSize
		return NewError("Collision Context can be max 255 characters")
	} //end if
	//--
	pubKeyB64 = BytTrimWhitespaces(pubKeyB64)
	if(BytesEmpty(pubKeyB64)) {
		return NewError("B64 Public Key is Empty, Null")
	} //end if
	//--
	var pubKeyRaw []byte = Base64BytDecode(pubKeyB64)
	if(BytesEmpty(pubKeyRaw)) {
		return NewError("Public Key B64 Decode Failed, Null")
	} //end if
	//--
	sigDataB64 = BytTrimWhitespaces(sigDataB64)
	if(BytesEmpty(sigDataB64)) {
		return NewError("B64 Signature is Empty, Null")
	} //end if
	//--
	var sigDataRaw []byte = Base64BytDecode(sigDataB64)
	if(BytesEmpty(sigDataRaw)) {
		return NewError("Signature B64 Decode Failed, Null")
	} //end if
	//--
	if(BytesEmpty(dataToCheck)) {
		return NewError("Message Data is Empty, Null")
	} //end if
	//--
	if(edx448.Verify(pubKeyRaw, dataToCheck, sigDataRaw[:], collisionContext) != true) {
		return NewError(EdDsaErrInvalidSignature)
	} //end if
	//--
	return nil // Signature Verified
	//--
} //END FUNCTION


func Edx448Sign(privKeyB64 []byte, pubKeyB64 []byte, dataToSign []byte, collisionContext string) (error, string) {
	//--
	defer PanicHandler()
	//--
	// as standard the collisionContext is empty ; if non empty will be like a namespace separation ; max 255 characters
	//--
	if(len(collisionContext) > 255) { // sync with Edx448 ContextMaxSize
		return NewError("Collision Context can be max 255 characters"), ""
	} //end if
	//--
	privKeyB64 = BytTrimWhitespaces(privKeyB64)
	if(BytesEmpty(privKeyB64)) {
		return NewError("B64 Private Key is Empty, Null"), ""
	} //end if
	//--
	var privKeyRaw []byte = Base64BytDecode(privKeyB64)
	if(BytesEmpty(privKeyRaw)) {
		return NewError("Private Key B64 Decode Failed, Null"), ""
	} //end if
	//--
	pubKeyB64 = BytTrimWhitespaces(pubKeyB64)
	if(BytesEmpty(pubKeyB64)) {
		return NewError("B64 Public Key is Empty, Null"), ""
	} //end if
	//--
	var pubKeyRaw []byte = Base64BytDecode(pubKeyB64)
	if(BytesEmpty(pubKeyRaw)) {
		return NewError("Public Key B64 Decode Failed, Null"), ""
	} //end if
	//--
	if(BytesEmpty(dataToSign)) {
		return nil, ""
	} //end if
	//--
	sigData := edx448.Sign(privKeyRaw, dataToSign, collisionContext)
	if(BytesEmpty(sigData)) {
		return NewError("Sign Failed, Null"), ""
	} //end if
	sigData = BytTrimWhitespaces(Base64BytEncode(sigData))
	if(BytesEmpty(sigData)) {
		return NewError("Sign Failed, Null"), ""
	} //end if
	//--
	errVfy := Edx448Verify(pubKeyB64, sigData, dataToSign, collisionContext)
	if(errVfy != nil) {
		return NewError("Sign Verification Failed: " + errVfy.Error()), ""
	} //end if
	//--
	return nil, string(sigData)
	//--
} //END FUNCTION


//-----


func eddsaPEMEncodeSerial(algoName string, pubKey []byte) (string, error) {
	//--
	return Poly1305(string(MdByt5(CrcByt64e(pubKey))), algoName, false)
	//--
} //END FUNCTION


func eddsaPEMEncodePubKey(oid pki.AsnObjectIdentifier, algoName string, pubKey []byte) ([]byte, error) { // pubKeyPEM, err
	//--
	defer PanicHandler()
	//--
	if(oid == nil) {
		return nil, NewError("ASN.1 Oid is Null")
	} //end if
	if(len(pubKey) <= 0) {
		return nil, NewError("Public Key Seed is Empty")
	} //end if
	//--
	pxk, errPxk := pki.MarshalPKIXPublicKey(oid, pubKey)
	if(errPxk != nil) {
		return nil, errPxk
	} //end if
	if(pxk == nil) {
		return nil, NewError("PKIX Public Key is Null")
	} //end if
	//--
	serial, errSerial := eddsaPEMEncodeSerial(algoName, pubKey)
	if(errSerial != nil) {
		return nil, NewError("PKIX Public Key serial failed: " + errSerial.Error())
	} //end if
	//--
	pmK, errPmK := pki.EncodePEMPublicKey(pxk, "EdDSA/" + algoName, serial)
	if(errPmK != nil) {
		return nil, errPmK
	} //end if
	//--
	return pmK, nil
	//--
} //END FUNCTION


func eddsaPEMEncodePrivKey(oid pki.AsnObjectIdentifier, algoName string, pubKey []byte, privKeySeed []byte, password []byte) ([]byte, error) { // privKeyPEM, err
	//--
	defer PanicHandler()
	//--
	if(oid == nil) {
		return nil, NewError("ASN.1 Oid is Null")
	} //end if
	if(len(privKeySeed) <= 0) {
		return nil, NewError("Private Key Seed is Empty")
	} //end if
	//--
	asnBytes, errAsn := pki.MarshalPKCS8PrivateKey(oid, privKeySeed) // for EdDSA the ASN1 private key stores just the seed ! after unmarshal key must be regenerated from seed for EdDSA
	if(errAsn != nil) {
		return nil, errAsn
	} //end if
	if(len(asnBytes) <= 0) {
		return nil, NewError("PKCS8 Private Key is Null")
	} //end if
	//--
	var encCipher string = ""
	if(len(password) > 0) {
		encCipher = pkie.CipherDef + "," + pkie.CipherParamsDef
		var errEncipher error
		asnBytes, errEncipher = pkie.EncryptPKCS8PrivateKey(asnBytes, password, nil) // use default options: AES256-GCM/SHA3-512
		if(errEncipher != nil) {
			return nil, NewError("PKCS8 Private Key Encryption failed: " + errEncipher.Error())
		} //end if
		if(len(asnBytes) <= 0) {
			return nil, NewError("PKCS8 Private Key Encryption failed, Null")
		} //end if
	} //end if
	//--
	serial, errSerial := eddsaPEMEncodeSerial(algoName, pubKey)
	if(errSerial != nil) {
		return nil, NewError("PKIX Public Key serial failed: " + errSerial.Error())
	} //end if
	//--
	smK, errSmK := pki.EncodePEMPrivateKey(asnBytes, "EdDSA/" + algoName, serial, encCipher)
	if(errSmK != nil) {
		return nil, errSmK
	} //end if
	if(len(smK) <= 0) {
		return nil, NewError("PEM Private Key is Null")
	} //end if
	//--
	return smK, nil
	//--
} //END FUNCTION


func eddsaPEMDecodePubKey(oid pki.AsnObjectIdentifier, pubKeyPEM []byte) ([]byte, error) { // asnBytes, err
	//--
	defer PanicHandler()
	//--
	if(oid == nil) {
		return nil, NewError("ASN.1 Oid is Null")
	} //end if
	//--
	pubKeyPEM = BytTrimWhitespaces(pubKeyPEM)
	if(len(pubKeyPEM) <= 0) {
		return nil, NewError("PEM Public Key is Empty")
	} //end if
	//--
	asnPubKey, errPemDecPub := pki.DecodePEMPublicKey(pubKeyPEM)
	if(errPemDecPub != nil) {
		return nil, errPemDecPub
	} //end if
	if(len(asnPubKey) <= 0) {
		return nil, NewError("PEM Decoded Public Key is Empty")
	} //end if
	//--
	asnBytes, errDecPub := pki.ParsePKIXPublicKey(oid, asnPubKey)
	if(errDecPub != nil) {
		return nil, errDecPub
	} //end if
	if(len(asnBytes) <= 0) {
		return nil, NewError("PKIX Decoded Public Key is Empty")
	} //end if
	//--
	return asnBytes, nil
	//--
} //END FUNCTION


func eddsaPEMDecodePrivKey(oid pki.AsnObjectIdentifier, privKeyPEM []byte, password []byte) ([]byte, error) { // asnBytes, err
	//--
	defer PanicHandler()
	//--
	if(oid == nil) {
		return nil, NewError("ASN.1 Oid is Null")
	} //end if
	//--
	privKeyPEM = BytTrimWhitespaces(privKeyPEM)
	if(len(privKeyPEM) <= 0) {
		return nil, NewError("PEM Private Key is Empty")
	} //end if
	//--
	asnPrivKey, errPemDecPriv := pki.DecodePEMPrivateKey(privKeyPEM)
	if(errPemDecPriv != nil) {
		return nil, errPemDecPriv
	} //end if
	if(len(asnPrivKey) <= 0) {
		return nil, NewError("PEM Decoded Private Key is Empty")
	} //end if
	//--
	if(len(password) > 0) {
		var errEncipher error
		asnPrivKey, errEncipher = pkie.DecryptPKCS8PrivateKey(asnPrivKey, password) // use default options: AES256-CBC/SHA3-512
		if(errEncipher != nil) {
			return nil, NewError("PKCS8 Private Key Decryption failed: " + errEncipher.Error())
		} //end if
		if(len(asnPrivKey) <= 0) {
			return nil, NewError("PKCS8 Private Key Decryption failed, Null")
		} //end if
	} //end if
	//--
	asnBytes, errDecPriv := pki.ParsePKCS8PrivateKey(oid, asnPrivKey) // for EdDSA the ASN1 private key stores just the seed ! after unmarshal key must be regenerated from seed for EdDSA
	if(errDecPriv != nil) {
		return nil, errDecPriv
	} //end if
	if(len(asnBytes) <= 0) {
		return nil, NewError("PKCS8 Decoded Private Seed Key is Empty")
	} //end if
	//--
	return asnBytes, nil
	//--
} //END FUNCTION


//----- #


// #END
