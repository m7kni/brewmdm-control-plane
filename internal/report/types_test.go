package report

import "testing"

func TestReportMetadataRequiresFullySuppliedLimits(t *testing.T) {
	limits := Limits{MaximumWindowSeconds: 1, DefaultWindowSeconds: 1, MaximumRowsPerReport: 1, MaximumExportBytes: 1, ScheduleCadenceMinimumSeconds: 1, DefaultScheduleCadenceSeconds: 1, MaximumRecipientsPerSchedule: 1}
	metadata, err := ReportMetadata(limits)
	if err != nil || len(metadata.Types) != 8 || metadata.Types[4] != EndpointUpdateVariants || metadata.Types[5] != PatchCompliance || metadata.Types[6] != TitlePatch || metadata.Types[7] != CustomAttributes {
		t.Fatalf("ReportMetadata() = %#v, %v", metadata, err)
	}
	if Schedulable(TitlePatch) || Schedulable(CustomAttributes) || !Schedulable(PatchCompliance) {
		t.Fatal("on-demand snapshots must not change digest availability")
	}
	limits.MaximumRowsPerReport = 0
	if _, err := ReportMetadata(limits); err == nil {
		t.Fatal("ReportMetadata accepted an omitted limit")
	}
}
