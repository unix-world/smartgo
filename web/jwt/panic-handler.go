
package jwt

// added by unixman r.20250107 # modified r.20260922

import (
	"log"

	"runtime/debug"
)

func panicHandler() {
	if panicInfo := recover(); panicInfo != nil {
		log.Println("[ERROR] !!! PANIC Recovered:", panicInfo, "by SmartGo.Web.JWT")
		log.Println("[PANIC] !!! Debug Stack Trace:", string(debug.Stack()), "from SmartGo.Web.JWT")
	} //end if
}

// #end
