package main

import (
	"context"
	"errors"
)

// scheduledRunners is every runner the maintenance runtime starts, each placed
// in exactly one of two sets. A runner that monitors its own node, or takes its
// work with a row lock or a lease of its own is in the claimed set, and every node runs it: more nodes
// do more of that work. Every other runner is in the singleton set and runs
// only on the node that holds the maintenance lease, so the scheduled work
// happens once however many nodes serve.
//
// A new runner gets a field here and a line in claimed or singleton. The guard
// test fills every field by reflection, which is why the fields are exported,
// and fails for one that is in neither set or in both.
type scheduledRunners struct {
	// Claimed set.
	Node               serviceRunner // this node's registry heartbeat
	DeviceWatch        serviceRunner // this node's view of the device edge
	MaintenanceDomains serviceRunner // retention, transient, invitation and quota, by leased cursor
	ADEProfileWorker   serviceRunner
	PushDispatcher     serviceRunner
	LayerComposer      serviceRunner
	SignInWatch        serviceRunner // checks this node’s path to the sign-in provider

	// Singleton set.
	WrappingKeyRewrap         serviceRunner // finishes a wrapping-key rotation
	ReceiptMaintenance        serviceRunner
	MDMMaintenance            serviceRunner
	AppleBusiness             serviceRunner
	ProfileRouting            serviceRunner
	EnrolmentLock             serviceRunner
	DeviceReconciliation      serviceRunner
	CohortReconciliation      serviceRunner
	AppsCatalogueSync         serviceRunner
	PackageCatalogueSweep     serviceRunner
	DefinitionRollout         serviceRunner // patcher consent to profile and definition files
	PackageReleaseChecker     serviceRunner
	ServiceCertificateRenewal serviceRunner
	PostureSweep              serviceRunner
	OperationExpiry           serviceRunner
	GroupEvaluation           serviceRunner
	VettedCommandRetention    serviceRunner
	UpgradeSafetyReplaySweep  serviceRunner
	RollupRepair              serviceRunner
	Remediation               serviceRunner
	PurchasingExpiry          serviceRunner
	AdvisoryPeriodicRefresh   serviceRunner
	GitRefresh                serviceRunner
}

func (runners scheduledRunners) claimed() []serviceRunner {
	return []serviceRunner{
		runners.Node,
		runners.DeviceWatch,
		runners.MaintenanceDomains,
		runners.ADEProfileWorker,
		runners.PushDispatcher,
		runners.LayerComposer,
		runners.SignInWatch,
	}
}

func (runners scheduledRunners) singleton() []serviceRunner {
	return []serviceRunner{
		runners.WrappingKeyRewrap,
		runners.ReceiptMaintenance,
		runners.MDMMaintenance,
		runners.AppleBusiness,
		runners.ProfileRouting,
		runners.EnrolmentLock,
		runners.DeviceReconciliation,
		runners.CohortReconciliation,
		runners.AppsCatalogueSync,
		runners.PackageCatalogueSweep,
		runners.DefinitionRollout,
		runners.PackageReleaseChecker,
		runners.ServiceCertificateRenewal,
		runners.PostureSweep,
		runners.OperationExpiry,
		runners.GroupEvaluation,
		runners.VettedCommandRetention,
		runners.UpgradeSafetyReplaySweep,
		runners.RollupRepair,
		runners.Remediation,
		runners.PurchasingExpiry,
		runners.AdvisoryPeriodicRefresh,
		runners.GitRefresh,
	}
}

// runtime is the maintenance runtime: the claimed set, and the singleton set
// held behind the maintenance lease.
func (runners scheduledRunners) runtime(lease maintenanceLease) serviceRunner {
	return combinedServiceRunner{services: append(runners.claimed(),
		leasedServiceRunner{lease: lease, service: combinedServiceRunner{services: runners.singleton()}})}
}

// maintenanceLease runs work only while this node holds the maintenance lease
// and ends work's context when the node loses it.
type maintenanceLease interface {
	Run(ctx context.Context, work func(context.Context) error) error
}

type leasedServiceRunner struct {
	lease   maintenanceLease
	service serviceRunner
}

func (runner leasedServiceRunner) Run(ctx context.Context) error {
	if runner.lease == nil || runner.service == nil || ctx == nil {
		return errors.New("leased service dependencies are unavailable")
	}
	return runner.lease.Run(ctx, runner.service.Run)
}

// serviceRunnerFunc adapts a blocking function to a runner.
type serviceRunnerFunc func(context.Context) error

func (run serviceRunnerFunc) Run(ctx context.Context) error {
	if run == nil || ctx == nil {
		return errors.New("service runner is unavailable")
	}
	return run(ctx)
}
