package capture

// LabBuild reports whether this binary is the stage evidence build: the only
// build that arms capture from its environment, and one that configuration
// refuses in production. The labcapture build tag, which the image build adds
// only for its lab capture argument, selects it (#1694).
func LabBuild() bool { return labBuild }
