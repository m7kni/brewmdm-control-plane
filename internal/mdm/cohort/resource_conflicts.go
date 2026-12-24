package cohort

func configurationKind(kind Kind) bool {
	return kind == ProfileWorkload || kind == DeclarationWorkload || kind == UpdateWorkload
}
