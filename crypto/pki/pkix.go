
package pki

// r.20260922
// inspired from go 1.27, crypto/x509/pkcs8.go
// (c) 2026-present unix-world.org
// License: BSD

import (
	"errors"

	"time"
	"bytes"
	"strings"

	"encoding/asn1"
	"encoding/pem"
)


type pkixPublicKey struct {
	Algo      AlgorithmIdentifier
	BitString asn1.BitString
}

type publicKeyInfo struct {
	Raw       asn1.RawContent
	Algorithm AlgorithmIdentifier
	PublicKey asn1.BitString
}


func MarshalPKIXPublicKey(oid AsnObjectIdentifier, pubBytes []byte) ([]byte, error) {
	//--
	if(oid == nil) {
		return nil, errors.New("pki marshal pkix: oid is null")
	} //end if
	if(len(pubBytes) <= 0) {
		return nil, errors.New("pki marshal pkix: input public key data is empty")
	} //end if
	//--
	publicKeyAlgorithm := AlgorithmIdentifier{
		Algorithm: oid,
	}
	//--
	pkix := pkixPublicKey{
		Algo: publicKeyAlgorithm,
		BitString: asn1.BitString{
			Bytes:     pubBytes,
			BitLength: 8 * len(pubBytes),
		},
	}
	//--
	asnBytes, err := asn1.Marshal(pkix)
	if(err != nil) {
		return nil, errors.New("pki marshal pkix: ASN.1 failed: " + err.Error())
	} //end if
	if(len(asnBytes) <= 0) {
		return nil, errors.New("pki marshal pkix: ASN.1 failed, Null")
	} //end if
	//--
	return asnBytes, err
	//--
} //END FUNCTION


func ParsePKIXPublicKey(oid AsnObjectIdentifier, pubDerBytes []byte) ([]byte, error) {
	//--
	if(oid == nil) {
		return nil, errors.New("pki parse pkix: oid is null")
	} //end if
	if(len(pubDerBytes) <= 0) {
		return nil, errors.New("pki parse pkix: input public key data is empty")
	} //end if
	//--
	var keyData publicKeyInfo
	//--
	rest, err := asn1.Unmarshal(pubDerBytes, &keyData)
	if(err != nil) {
		return nil,  errors.New("pki parse pkix: ASN.1 failed: " + err.Error())
	} //end if
	if(len(rest) > 0) {
		return nil, errors.New("pki parse pkix: trailing data after ASN.1 of public-key")
	} //end if
	//--
	var data []byte
	oidParsed := keyData.Algorithm.Algorithm
	if(!oidParsed.Equal(oid)) {
		return nil, errors.New("pki parse pkix: unexpected public key algorithm")
	} //end if
	//--
	params := keyData.Algorithm.Parameters
	if(len(params.FullBytes) > 0) { // this is mostly for EdDSA
		return nil, errors.New("pki parse pkix: public key encoded with illegal parameters")
	} //end if
//	data = keyData.PublicKey.Bytes // older method use in SmartGo X509
 	data = keyData.PublicKey.RightAlign() // as used in go source X509
 	if(len(data) <= 0) {
		return nil, errors.New("pki parse pkix: decoded public key is empty")
	} //end if
	//--
	return data, nil
	//--
} //END FUNCTION


func DecodePEMPublicKey(pubPem []byte) ([]byte, error) {
	//--
	if(len(pubPem) <= 0) {
		return nil, errors.New("pem decode pub: input public key data is empty")
	} //end if
	//--
	block, rest := pem.Decode(pubPem)
	if(block == nil) {
		return nil, errors.New("pem decode pub: no block found")
	} //end if
	if(len(rest) > 0) {
		return nil, errors.New("pem decode pub: trailing data")
	} //end if
	//--
	if(strings.ToUpper(strings.TrimSpace(block.Type)) != pemPublicKeyTag) {
		return nil, errors.New("pem decode pub: block type is not public key")
	} //end if
	//--
	if(len(block.Bytes) <= 0) {
		return nil, errors.New("pem decode pub: failed, block is null")
	} //end if
	//--
	return block.Bytes, nil
	//--
} //END FUNCTION


func EncodePEMPublicKey(pubBytes []byte, algo string, serial string) ([]byte, error) {
	//--
	if(len(pubBytes) <= 0) {
		return nil, errors.New("pem encode pub: input public key data is empty")
	} //end if
	//--
	hdrs := map[string]string{
		pemHdrKeyAlgoType: strings.TrimSpace(algo),
		pemHdrKeyDateTime: time.Now().UTC().Format(dateTimeFormat),
		pemHdrKeyCreatedBy: IssuerName,
	}
	//--
	serial = strings.TrimSpace(serial)
	if(serial != "") {
		hdrs[pemHdrKeySerial] = serial
	} //end if
	//--
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type: pemPublicKeyTag,
		Headers: hdrs,
		Bytes: pubBytes,
	})
	pubPEM = bytes.TrimSpace(pubPEM)
	if(len(pubPEM) <= 0) {
		return nil, errors.New("pem encode pub: failed, pem is empty")
	} //end if
	//--
	return pubPEM, nil
	//--
} //END FUNCTION


// #end
