
package edx25519

// by unixman # r.20260922


func GetPublicKeyFromPrivateKey(privateKey PrivateKey) PublicKey {
	var publicKey PublicKey
	var okAssert bool = false
	publicKey, okAssert = privateKey.Public().(PublicKey)
	if(!okAssert) {
		return nil
	}
	return publicKey
}

func GetPrivateKeyToBytes(privateKey PrivateKey) []byte {
	return []byte(privateKey)
}

func GetPublicKeyToBytes(publicKey PublicKey) []byte {
	return []byte(publicKey)
}

func GetPrivateKeyFromBytes(pKey []byte) PrivateKey {
	return PrivateKey(pKey)
}

func GetPublicKeyFromBytes(pKey []byte) PublicKey {
	return PublicKey(pKey)
}


// #end
