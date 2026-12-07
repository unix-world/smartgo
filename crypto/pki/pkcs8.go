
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


type pkcs8 struct {
	Version    int
	Algo       AlgorithmIdentifier
	PrivateKey []byte
	// optional attributes omitted.
}


func MarshalPKCS8PrivateKey(oid AsnObjectIdentifier, privBytes []byte) ([]byte, error) {
	//--
	if(oid == nil) {
		return nil, errors.New("pki marshal pkcs8: oid is null")
	} //end if
	if(len(privBytes) <= 0) {
		return nil, errors.New("pki marshal pkcs8: input private key data is empty")
	} //end if
	//--
	var privKey pkcs8
	//--
	privKey.Algo = AlgorithmIdentifier{
		Algorithm: oid,
	}
	asnPrivateKey, err := asn1.Marshal(privBytes)
	if(err != nil) {
		return nil, errors.New("pki pkcs8: failed to marshal private key: " + err.Error())
	}
	privKey.PrivateKey = asnPrivateKey
	//--
	asnBytes, errEnc := asn1.Marshal(privKey)
	if(errEnc != nil) {
		return nil, errors.New("pki pkcs8: ASN.1 encode failed: " + errEnc.Error())
	} //end if
	if(len(asnBytes) <= 0) {
		return nil, errors.New("pki pkcs8: ASN.1 encode failed, null")
	} //end if
	//--
	return asnBytes, nil
	//--
} //END FUNCTION


func ParsePKCS8PrivateKey(oid AsnObjectIdentifier, privDerBytes []byte) ([]byte, error) {
	//--
	if(oid == nil) {
		return nil, errors.New("pki parse pkcs8: oid is null")
	} //end if
	if(len(privDerBytes) <= 0) {
		return nil, errors.New("pki parse pkcs8: input private key data is empty")
	} //end if
	//--
	var privKey pkcs8
	_, errAsn := asn1.Unmarshal(privDerBytes, &privKey)
	if(errAsn != nil) {
		return nil,  errors.New("pki parse pkcs8: ASN.1 failed: " + errAsn.Error())
	} //end if
	//--
	if(!privKey.Algo.Algorithm.Equal(oid)) {
		return nil, errors.New("pki parse pkcs8: unexpected public key algorithm")
	} //end if
	//--
	lFB := len(privKey.Algo.Parameters.FullBytes)
	if(lFB > 0) { // this is mostly for EdDSA
		return nil, errors.New("pki parse pkcs8: invalid private key parameters")
	} //end if
	//--
	var data []byte
	_, err := asn1.Unmarshal(privKey.PrivateKey, &data)
	if(err != nil) {
		return nil, errors.New("pki parse pkcs8: invalid private key: " + err.Error())
	} //end if
	if(len(data) <= 0) {
		return nil, errors.New("pki parse pkcs8: private key is null")
	} //end if
	//--
	return data, nil
	//--
} //END FUNCTION


func DecodePEMPrivateKey(privPem []byte) ([]byte, error) {
	//--
	if(len(privPem) <= 0) {
		return nil, errors.New("pem decode priv: input private key data is empty")
	} //end if
	//--
	block, rest := pem.Decode(privPem)
	if(block == nil) {
		return nil, errors.New("pem decode priv: no block found")
	} //end if
	if(len(rest) > 0) {
		return nil, errors.New("pem decode priv: trailing data")
	} //end if
	//--
	var upBlockType string = strings.ToUpper(strings.TrimSpace(block.Type))
	if((upBlockType != pemPrivateKeyTag) && (upBlockType != pemPrivateKeyEncTag)) {
		return nil, errors.New("pem decode priv: block type is not private key")
	} //end if
	//--
	if(len(block.Bytes) <= 0) {
		return nil, errors.New("pem decode priv: failed, block is null")
	} //end if
	//--
	return block.Bytes, nil
	//--
} //END FUNCTION


func EncodePEMPrivateKey(privBytes []byte, algo string, serial string, cipherName string) ([]byte, error) {
	//--
	if(len(privBytes) <= 0) {
		return nil, errors.New("pem encode priv: input private key data is empty")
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
	cipherName = strings.TrimSpace(cipherName)
	var kTyp string = pemPrivateKeyTag
	if(cipherName != "") {
		hdrs[pemHdrKeyProcType] = pemHdrValProcType
		hdrs[pemHdrKeyDekInfo] = cipherName
		kTyp = pemPrivateKeyEncTag
	} //end if
	//--
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type: kTyp,
		Headers: hdrs,
		Bytes: privBytes,
	})
	privPEM = bytes.TrimSpace(privPEM)
	if(len(privPEM) <= 0) {
		return nil, errors.New("pem encode priv: failed, pem is empty")
	} //end if
	//--
	return privPEM, nil
	//--
} //END FUNCTION


// #end
