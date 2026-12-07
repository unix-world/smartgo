
// GO Lang :: SmartGo :: Smart.Go.Framework
// (c) 2020-present unix-world.org
// r.20261207.2358 :: STABLE

// REQUIRE: go 1.24 or later (depends on Go generics, available since go 1.18 but stable only since go 1.19)
package smartgo

// {{{SYNC-REGISTER-LIB-CRYPTO-SHA3-UXM-HASHES}}}
import ( // import sha3 below to register the hashes in lib crypto, to use these ones not the go originals which in many situations are overheaded ...
	"github.com/unix-world/smartgo/crypto/sha3"
	"github.com/unix-world/smartgo/crypto/blake2b"
)

//-----

const (
	VERSION string = "v.20261207.2358"
	NAME string = "SmartGo"

	DESCRIPTION string = "Smart.Framework.Go"
	COPYRIGHT string = "(c) 2021-present, unix-world.org"
)

var (
	DEBUG bool = false
)

//-----


func init() {
	//--
	if(sha3.VERSION == "") { // required overall ; this is just for forcing this library to use the uxm version of sha3 by import above, safer than using _ as import ;-)
		panic("SmartGo: Sha3 (uxm) version is empty")
		return
	} //end if
	//--
	if(blake2b.VERSION == "") { // required by argon2 ; this is just for forcing this library to use the uxm version of blake2b by import above, safer than using _ as import ;-)
		panic("SmartGo: Blake2b (uxm) version is empty")
		return
	} //end if
	//--
	registerMimeTypes()
	//--
} //END FUNCTION


//-----


// #END
