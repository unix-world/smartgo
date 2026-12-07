
package pki

// r.20260922
// inspired from go 1.27, crypto/x509/pkcs8.go
// (c) 2026-present unix-world.org
// License: BSD

import (
	"encoding/asn1"
)


const (
	IssuerName               string = "SmartGo.PKI"

	pemHdrKeyCreatedBy       string = "Created-By"
	pemHdrKeyAlgoType        string = "Algo-Type"
	pemHdrKeyDateTime        string = "Date-Time"
	pemHdrKeySerial          string = "Serial"
	pemHdrKeyDekInfo         string = "DEK-Info"
	pemHdrKeyProcType        string = "Proc-Type"
	pemHdrValProcType        string = "4,ENCRYPTED"

	pemPrivateKeyEncTag      string = "ENCRYPTED PRIVATE KEY"
	pemPrivateKeyTag         string = "PRIVATE KEY"
	pemPublicKeyTag          string = "PUBLIC KEY"

	pemStartTag              string = "-----BEGIN "
	pemEndTag                string = "-----END "
	pemSeparatorTag          string = "-----"

	PemPrivateKeyEncStartTag string = pemStartTag + pemPrivateKeyEncTag + pemSeparatorTag
	PemPrivateKeyEncEndTag   string = pemEndTag   + pemPrivateKeyEncTag + pemSeparatorTag

	PemPrivateKeyStartTag    string = pemStartTag + pemPrivateKeyTag    + pemSeparatorTag
	PemPrivateKeyEndTag      string = pemEndTag   + pemPrivateKeyTag    + pemSeparatorTag

	PemPublicKeyStartTag     string = pemStartTag + pemPublicKeyTag     + pemSeparatorTag
	PemPublicKeyEndTag       string = pemEndTag   + pemPublicKeyTag     + pemSeparatorTag

	dateTimeFormat           string = "2006-01-02 15:04:05 -0700" // GO EPOCH: WITH TIME, WITH TZ OFFSET
)


type AsnObjectIdentifier = asn1.ObjectIdentifier


type AlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}


// #end
