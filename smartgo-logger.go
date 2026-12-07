
// GO Lang :: SmartGo :: Smart.Go.Framework
// (c) 2020-present unix-world.org
// r.20261207.2358 :: STABLE
// [ LOGGER ]

// REQUIRE: go 1.24 or later
package smartgo

import (
	"log"
	"fmt"

	"io"
	"os"

	logutils "github.com/unix-world/smartgo/utils/log-utils"
	color    "github.com/unix-world/smartgo/ui/colorstring"
)

const (
	LOG_MAX_MSG_LEN uint32 = 65535 * 4 // max log message length ; by ex, slhdsa signatures are longer than 65535 (65k), so let instead 256k
)

//-----


//func FatalError(logMessages ...interface{}) {
func FatalError(logMessages ...any) {
	//--
//	log.Println("[ERROR]", "! FATAL !", ObjectToString(logMessages...))
	//-- fix for above, does not expand with between spaces
	var txtLog string = ""
	for _, e := range logMessages {
		txtLog += ObjectToString(e) + " "
	} //end for
	log.Println("[ERROR]", "! FATAL !", StrTrimWhitespaces(txtLog))
	//--
	os.Exit(1)
	//--
} //END FUNCTION


//-----


func LogUseUtcTime() {
	//--
	logUseLocalTime = false // default
	//--
} //END FUNCTION


func LogUseLocalTime() {
	//--
	logUseLocalTime = true
	//--
} //END FUNCTION


//-----


func LogToStdErr(level string) {
	//--
	setLogLevelOutput(level, os.Stderr)
	//--
} //END FUNCTION


func LogToConsole(level string, withColorsOnConsole bool) {
	//--
	if(AppGetRunInBackground()) {
		withColorsOnConsole = false
	} //end if
	//--
	logColoredOnConsole = withColorsOnConsole
	//--
	log.SetFlags(0) // custom log with colors, reset all flags
	setLogLevelOutput(level, new(logWriterWithColors))
	//--
} //END FUNCTION


func LogToFile(level string, pathForLogs string, theFormat string, alsoOnConsole bool, withColorsOnConsole bool) {
	//--
	pathForLogs = StrTrimWhitespaces(pathForLogs) // must be (with trailing slash, dir must be existing): a/relative/path/to/log/ | /an/absolute/path/to/log/
	pathForLogs = SafePathFixSeparator(pathForLogs)
	//--
	if(isLogPathSafeDir(pathForLogs) == true) {
		//--
		logColoredOnConsole = withColorsOnConsole
		logToFileAlsoOnConsole = alsoOnConsole
		//--
		logFilePath = pathForLogs // assign
		if(theFormat == "json") {
			logFileFormat = "json"
		} else {
			logFileFormat = "plain"
		} //end if
		//--
		log.SetFlags(0) // custom log, reset all flags
		setLogLevelOutput(level, new(logWriterFile))
		//--
	} else {
		//--
		LogToConsole(level, withColorsOnConsole)
		//--
		log.Fatal("[ERROR] !!!!!!! Cannot Log to File !!!!!!! the Log Path is Invalid or does not exists: `" + pathForLogs + "` !!!!!!!")
		//--
	} //end if
	//--
} //END FUNCTION


//-----


// PRIVATES
var logFilePath string = ""
var logFileFormat string = "plain" // can be: "plain" | "json"
var logToFileAlsoOnConsole bool = false
var logColoredOnConsole bool = false
var logUseLocalTime bool = false // default, logs will use UTC

// PRIVATES
type logWriterWithColors struct {}
func (writer logWriterWithColors) Write(bMsg []byte) (int, error) {
	//--
	if(len(bMsg) > int(LOG_MAX_MSG_LEN)) {
		bMsg = bMsg[0:LOG_MAX_MSG_LEN]
	} //end if
	//--
	var theMsg string = string(bMsg)
	if(AppGetRunInBackground()) { // if production env
		theMsg = StrNormalizeSpaces(theMsg)
	} //end if
	theMsg = StrTrimWhitespaces(theMsg)
	//--
	var hdrMsg string = StrToUpper(StrSubstr(theMsg, 0, 16))
	//--
	if(logColoredOnConsole) {
		if((StrStartsWith(hdrMsg, "[FATAL]") == true) || (StrStartsWith(hdrMsg, "[PANIC]") == true)) { // {{{SYNC-SMARTGO-ERR:LEVELS+COLORS}}}
			theMsg = color.MagentaString(StrTrimWhitespaces(string(bMsg))) // for data preserve the string how it is, except trim ! ; brown
		} else if((StrStartsWith(hdrMsg, "[ERROR]") == true) || (StrStartsWith(hdrMsg, "[ERR]") == true) || (StrStartsWith(hdrMsg, "[FAIL]") == true) || (StrStartsWith(hdrMsg, "[FAILED]") == true)) {
			theMsg = color.RedString(theMsg)
		} else if((StrStartsWith(hdrMsg, "[WARNING]") == true) || (StrStartsWith(hdrMsg, "[WARN]") == true) || (StrStartsWith(hdrMsg, "[EXCEPTION]") == true) || (StrStartsWith(hdrMsg, "[BROKEN]") == true) || (StrStartsWith(hdrMsg, "[REJECTED]") == true)) {
			theMsg = color.HiRedString(theMsg)
		} else if((StrStartsWith(hdrMsg, "[OK]") == true) || (StrStartsWith(hdrMsg, "[DONE]") == true) || (StrStartsWith(hdrMsg, "[SUCCESS]") == true) || (StrStartsWith(hdrMsg, "[COMPLETED]") == true) || (StrStartsWith(hdrMsg, "[PASSED]") == true)) {
			theMsg = color.HiGreenString(theMsg)
		} else if(StrStartsWith(hdrMsg, "[LOG]") == true) {
			theMsg = color.WhiteString(theMsg)
		} else if((StrStartsWith(hdrMsg, "[INFO]") == true) || (StrStartsWith(hdrMsg, "[INF]") == true)) {
			theMsg = color.HiYellowString(theMsg)
		} else if((StrStartsWith(hdrMsg, "[NOTICE]") == true) || (StrStartsWith(hdrMsg, "[NOTE]") == true)) {
			theMsg = color.HiBlueString(theMsg)
		} else if((StrStartsWith(hdrMsg, "[META]") == true) || (StrStartsWith(hdrMsg, "[HINT]") == true)) {
			theMsg = color.HiCyanString(theMsg)
		} else if((StrStartsWith(hdrMsg, "[DATA]") == true) || (StrStartsWith(hdrMsg, "[SNAPSHOT]") == true)) {
			theMsg = color.YellowString(StrTrimWhitespaces(string(bMsg))) // for data preserve the string how it is, except trim ! ; brown
		} else if((StrStartsWith(hdrMsg, "[DEBUG]") == true) || (StrStartsWith(hdrMsg, "[DBG]") == true)) {
			theMsg = color.HiMagentaString(theMsg)
		} else { // ALL OTHER CASES
			theMsg = color.HiGreyString(theMsg)
		} //end if else
	} //end if
	//--
	var dTime string = ""
	if(logUseLocalTime) {
		dTime = DateNowLocal()
	} else {
		dTime = DateNowUtc()
	} //end if else
	//--
	if(logColoredOnConsole) {
		return fmt.Println(color.GreyString("LOG | " + dTime + " | ") + theMsg)
	} else {
		return fmt.Println("LOG | " + dTime + " | " + theMsg)
	} //end if else
	//--
} //END FUNCTION

// PRIVATES
type logWriterFile struct {}
type logWriteJsonStruct struct {
	Type     string `json:"type"`
	DateTime string `json:"dateTime"`
	Message  string `json:"message"`
}
func (writer logWriterFile) Write(bMsg []byte) (int, error) {
	//--
	defer PanicHandler()
	//--
	if(len(bMsg) > int(LOG_MAX_MSG_LEN)) {
		bMsg = bMsg[0:LOG_MAX_MSG_LEN]
	} //end if
	//--
	var dTime string = ""
	if(logUseLocalTime) {
		dTime = DateNowLocal()
	} else {
		dTime = DateNowUtc()
	} //end if else
	//--
	var theErr string = ""
	var theMsg string = StrTrimWhitespaces(string(bMsg))
	var hdrMsg string = StrToUpper(StrSubstr(theMsg, 0, 16))
	//--
	var theType string = ""
	var colorMsg string = theMsg
	if((StrStartsWith(hdrMsg, "[FATAL]") == true) || (StrStartsWith(hdrMsg, "[PANIC]") == true)) {
		theType = "fatal"
		if(logColoredOnConsole) {
			colorMsg = color.MagentaString(colorMsg)
		} //end if
	} else if((StrStartsWith(hdrMsg, "[ERROR]") == true) || (StrStartsWith(hdrMsg, "[ERR]") == true) || (StrStartsWith(hdrMsg, "[FAIL]") == true) || (StrStartsWith(hdrMsg, "[FAILED]") == true)) { // {{{SYNC-SMARTGO-ERR:LEVELS+COLORS}}}
		theType = "error"
		if(logColoredOnConsole) {
			colorMsg = color.RedString(colorMsg)
		} //end if
	} else if((StrStartsWith(hdrMsg, "[WARNING]") == true) || (StrStartsWith(hdrMsg, "[WARN]") == true) || (StrStartsWith(hdrMsg, "[EXCEPTION]") == true) || (StrStartsWith(hdrMsg, "[BROKEN]") == true) || (StrStartsWith(hdrMsg, "[REJECTED]") == true)) {
		theType = "warning"
		if(logColoredOnConsole) {
			colorMsg = color.HiRedString(colorMsg)
		} //end if
	} else if((StrStartsWith(hdrMsg, "[OK]") == true) || (StrStartsWith(hdrMsg, "[DONE]") == true) || (StrStartsWith(hdrMsg, "[SUCCESS]") == true) || (StrStartsWith(hdrMsg, "[COMPLETED]") == true) || (StrStartsWith(hdrMsg, "[PASSED]") == true)) {
		theType = "ok"
		if(logColoredOnConsole) {
			colorMsg = color.HiGreenString(colorMsg)
		} //end if
	} else if(StrStartsWith(hdrMsg, "[LOG]") == true) {
		theType = "log"
		if(logColoredOnConsole) {
			colorMsg = color.WhiteString(colorMsg)
		} //end if
	} else if((StrStartsWith(hdrMsg, "[INFO]") == true) || (StrStartsWith(hdrMsg, "[INF]") == true)) {
		theType = "info"
		if(logColoredOnConsole) {
			colorMsg = color.HiYellowString(colorMsg)
		} //end if
	} else if((StrStartsWith(hdrMsg, "[NOTICE]") == true) || (StrStartsWith(hdrMsg, "[NOTE]") == true)) {
		theType = "notice"
		if(logColoredOnConsole) {
			colorMsg = color.HiBlueString(colorMsg)
		} //end if
	} else if((StrStartsWith(hdrMsg, "[META]") == true) || (StrStartsWith(hdrMsg, "[HINT]") == true)) {
		theType = "meta"
		if(logColoredOnConsole) {
			colorMsg = color.HiCyanString(colorMsg)
		} //end if
	} else if((StrStartsWith(hdrMsg, "[DATA]") == true) || (StrStartsWith(hdrMsg, "[SNAPSHOT]") == true)) {
		theType = "data"
		if(logColoredOnConsole) {
			colorMsg = color.YellowString(colorMsg) // brown
		} //end if
	} else if((StrStartsWith(hdrMsg, "[DEBUG]") == true) || (StrStartsWith(hdrMsg, "[DBG]") == true)) {
		theType = "debug"
		if(logColoredOnConsole) {
			colorMsg = color.HiMagentaString(colorMsg)
		} //end if
	} else { // ALL OTHER CASES
		theType = ""
		if(logColoredOnConsole) {
			colorMsg = color.HiGreyString(colorMsg)
		} //end if
	} //end if else
	//--
	if(isLogPathSafeDir(logFilePath) != true) {
		theErr = "[ERROR] SmartGo LogFile (" + logFileFormat + ") :: LogFile Path provided is not an existing directory or is not safe: `" + logFilePath + "`"
		if(logColoredOnConsole) {
			fmt.Println(color.RedString(theErr) + " : " + colorMsg)
		} else {
			fmt.Println(theErr + " : " + theMsg)
		} //end if
		return 0, NewError(theErr)
	} //end if
	//--
	var theErrFmtMsg error = nil
	var theFmtMsg string = ""
	var theLogPfx string = ""
	if(logFileFormat == "json") {
		theLogPfx = "json"
		jsonLogStruct := logWriteJsonStruct {
			Type     : theType,
			DateTime : dTime,
			Message  : theMsg, // not necessary to normalize spaces
		}
		theFmtMsg, theErrFmtMsg = JsonEncode(jsonLogStruct, false, false)
		if(theErrFmtMsg != nil) {
			theFmtMsg = ""
			fmt.Println(color.RedString("[ERROR] SmartGo Log JSON Encoding") + " : " + theErrFmtMsg.Error())
		} //end if
	} else if(logFileFormat == "plain") {
		theFmtMsg = StrNormalizeSpaces(theMsg)
	} else {
		theErr = "[ERROR] SmartGo LogFile Invalid Format (" + logFileFormat + ") for LogPath `" + logFilePath + "`"
		if(logColoredOnConsole) {
			fmt.Println(color.RedString(theErr) + " : " + colorMsg)
		} else {
			fmt.Println(theErr + " : " + theMsg)
		} //end if else
		return 0, NewError(theErr)
	} //end if else
	//--
	dtObjUtc := DateTimeStructUtc("")
	//--
	var theLogFile string = logFilePath + theLogPfx + "log" + "-" + dtObjUtc.Years + "-" + dtObjUtc.Months + "-" + dtObjUtc.Days + "-" + dtObjUtc.Hours + ".log"
	//--
	isSuccess, errMsg := SafePathFileWrite(theLogFile, "a", true, theFmtMsg + LINE_FEED)
	//--
	if(errMsg != nil) {
		theErr = "[ERROR] SmartGo LogFile (" + logFileFormat + ") write Error `" + theLogFile + "` :: " + errMsg.Error()
		if(logColoredOnConsole) {
			fmt.Println(color.RedString(theErr) + " : " + colorMsg)
		} else {
			fmt.Println(theErr + " : " + theMsg)
		} //end if else
		return 0, NewError(theErr)
	} //end if
	//--
	if(isSuccess != true) {
		theErr = "[ERROR] SmartGo LogFile (" + logFileFormat + ") :: FAILED to write to the log File: `" + theLogFile + "`"
		if(logColoredOnConsole) {
			fmt.Println(color.RedString(theErr) + " : " + colorMsg)
		} else {
			fmt.Println(theErr + " : " + theMsg)
		} //end if else
		return 0, NewError(theErr)
	} //end if
	//--
	if(logToFileAlsoOnConsole) {
		if(logColoredOnConsole) {
			return fmt.Println(color.GreyString("LOG | " + dTime + " | ") + colorMsg)
		} else {
			return fmt.Println("LOG | " + dTime + " | " + colorMsg)
		} //end if else
	} //end if
	//--
	return len(bMsg), nil
	//--
} //END FUNCTION


// PRIVATE
func setLogLevelOutput(level string, output io.Writer) { // Example: setLogLevelOutput("WARNING", os.Stderr)
	//--
	level = StrToUpper(StrTrimWhitespaces(level))
	//--
	switch(level) {
		case "DBG": 		fallthrough
		case "DEBUG":
			level = "DEBUG" // remap to debug
			break
		case "SNAPSHOT": 	fallthrough
		case "DATA":
			level = "DATA" // remap to data
			break
		case "HINT": 		fallthrough
		case "META":
			level = "META" // remap to meta
			break
		case "NOTE": 		fallthrough
		case "NOTICE":
			level = "NOTICE" // remap to notice
			break
		case "INF": 		fallthrough
		case "INFO":
			level = "INFO" // remap to info
			break
		case "LOG":
			// keep as is
			break
		case "PASSED": 		fallthrough
		case "COMPLETED": 	fallthrough
		case "DONE": 		fallthrough
		case "SUCCESS": 	fallthrough
		case "OK":
			level = "OK" // remap to ok
			break
		case "REJECTED": 	fallthrough
		case "BROKEN": 		fallthrough
		case "EXCEPTION": 	fallthrough
		case "WARN": 		fallthrough
		case "WARNING":
			level = "WARNING" // remap to warning
			break
		case "FAILED": 		fallthrough
		case "FAIL": 		fallthrough
		case "ERR": 		fallthrough
		case "ERROR":
			level = "ERROR" // remap to error
			break
		case "FATAL": 		fallthrough
		case "PANIC":
		default:
			level = "FATAL" // remap to fatal
	} //end switch
	//--
	filter := &logutils.LevelFilter{
		Levels: []logutils.LogLevel{"DEBUG", "DATA", "META", "NOTICE", "INFO", "LOG", "OK", "WARNING", "ERROR", "FATAL"},
		MinLevel: logutils.LogLevel(level),
		Writer: output,
	}
	//--
	log.SetOutput(filter)
	//--
} //END FUNCTION


// PRIVATE
func isLogPathSafeDir(pathForLogs string) bool {
	//--
	if((!PathIsSafeValidSafePath(pathForLogs)) ||
		(PathIsEmptyOrRoot(pathForLogs)) ||
		(PathIsBackwardUnsafe(pathForLogs)) ||
		(!PathExists(pathForLogs)) ||
		(!PathIsDir(pathForLogs)) ||
		(!StrEndsWith(pathForLogs, "/"))) {
		return false
	} //end if
	//--
	return true
	//--
} //END FUNCTION


//-----


// #END
