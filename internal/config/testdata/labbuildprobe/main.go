// Command labbuildprobe prints capture.LabBuild() for the build tags it was
// built with. TestCaptureLabBuildDefaultsOffAndTagTurnsItOn runs it.
package main

import (
	"fmt"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
)

func main() { fmt.Println(capture.LabBuild()) }
