package checkin

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"sync"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/nanomdm/mdm"
)

var ErrInvalidTokenUpdate = errors.New("invalid MDM TokenUpdate")

// EnrolmentState is the lifecycle projection maintained transactionally by a
// production store. UUID ownership is added by its storage adapter; the
// normalized channel is used only to resolve that UUID.
type EnrolmentState struct {
	Enabled          bool
	TokenUpdateTally int
	Topic            string
	PushMagic        string
	TokenHex         string
	UnlockToken      []byte
}

// MemoryService is a deterministic lifecycle implementation for protocol
// tests. It mirrors the transaction contract that the mdmdb adapter will use:
// Authenticate clears all device-channel enrolments, their queue and
// bootstrap escrow; only TokenUpdate enables a channel.
type MemoryService struct {
	mu        sync.Mutex
	states    map[string]EnrolmentState
	queues    map[string][]string
	bootstrap map[string][]byte
	ddm       map[string]ddmMessage
	certs     map[string]map[[32]byte]struct{}
}

type ddmMessage struct {
	endpoint string
	data     []byte
}

func NewMemoryService() *MemoryService {
	return &MemoryService{
		states:    make(map[string]EnrolmentState),
		queues:    make(map[string][]string),
		bootstrap: make(map[string][]byte),
		ddm:       make(map[string]ddmMessage),
		certs:     make(map[string]map[[32]byte]struct{}),
	}
}

func (service *MemoryService) associateCertificateLocked(deviceChannelID string, digest [32]byte) {
	if service.certs[deviceChannelID] == nil {
		service.certs[deviceChannelID] = make(map[[32]byte]struct{})
	}
	service.certs[deviceChannelID][digest] = struct{}{}
}

// AuthorizeCertificate rejects a valid but unrelated signer before any
// post-Authenticate message can mutate the claimed channel.
func (service *MemoryService) AuthorizeCertificate(_ context.Context, certificate *x509.Certificate, enrolment *mdm.Enrollment) error {
	if certificate == nil || enrolment == nil {
		return ErrUnauthenticated
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(enrolment)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(certificate.Raw)
	service.mu.Lock()
	defer service.mu.Unlock()
	if _, ok := service.certs[channel.DeviceChannelID][digest]; !ok {
		return ErrUnauthenticated
	}
	return nil
}

func (service *MemoryService) Authenticate(_ context.Context, message *mdm.Authenticate) error {
	channel, err := mdmboundary.ResolveEnrolmentChannel(&message.Enrollment)
	if err != nil {
		return err
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	service.authenticateLocked(channel.DeviceChannelID)
	return nil
}

func (service *MemoryService) authenticateLocked(deviceChannelID string) {
	for normalisedID, state := range service.states {
		if deviceIDFor(normalisedID) != deviceChannelID {
			continue
		}
		state.Enabled = false
		state.TokenUpdateTally = 0
		state.Topic, state.PushMagic, state.TokenHex = "", "", ""
		service.states[normalisedID] = state
		delete(service.queues, normalisedID)
	}
	delete(service.certs, deviceChannelID)
	delete(service.bootstrap, deviceChannelID)
}

func (service *MemoryService) AuthenticateWithCertificate(_ context.Context, certificate *x509.Certificate, message *mdm.Authenticate) error {
	if certificate == nil {
		return ErrUnauthenticated
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(&message.Enrollment)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(certificate.Raw)
	service.mu.Lock()
	defer service.mu.Unlock()
	service.authenticateLocked(channel.DeviceChannelID)
	service.associateCertificateLocked(channel.DeviceChannelID, digest)
	return nil
}

func (service *MemoryService) TokenUpdate(_ context.Context, message *mdm.TokenUpdate) error {
	channel, err := mdmboundary.ResolveEnrolmentChannel(&message.Enrollment)
	if err != nil || message.Topic == "" || message.PushMagic == "" || len(message.Token) == 0 {
		return ErrInvalidTokenUpdate
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	state := service.states[channel.NormalisedID]
	state.Enabled = true
	state.TokenUpdateTally++
	state.Topic, state.PushMagic, state.TokenHex = message.Topic, message.PushMagic, message.Token.String()
	if len(message.UnlockToken) != 0 {
		state.UnlockToken = append([]byte(nil), message.UnlockToken...)
	}
	service.states[channel.NormalisedID] = state
	return nil
}

func (*MemoryService) CheckOut(context.Context, *mdm.CheckOut) error { return ErrUnauthenticated }

func (service *MemoryService) CheckOutWithCertificate(_ context.Context, certificate *x509.Certificate, message *mdm.CheckOut) error {
	if certificate == nil || message == nil {
		return ErrUnauthenticated
	}
	der := append([]byte(nil), certificate.Raw...)
	if _, err := x509.ParseCertificate(der); err != nil {
		return ErrUnauthenticated
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(&message.Enrollment)
	if err != nil {
		return err
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	if _, ok := service.certs[channel.DeviceChannelID][sha256.Sum256(der)]; !ok {
		return ErrUnauthenticated
	}
	state := service.states[channel.NormalisedID]
	if !state.Enabled {
		return ErrUnauthenticated
	}
	state.Enabled = false
	state.TokenUpdateTally = 0
	state.Topic, state.PushMagic, state.TokenHex = "", "", ""
	service.states[channel.NormalisedID] = state
	return nil
}

func (service *MemoryService) SetBootstrapToken(_ context.Context, message *mdm.SetBootstrapToken) error {
	channel, err := mdmboundary.ResolveEnrolmentChannel(&message.Enrollment)
	if err != nil {
		return err
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	service.bootstrap[channel.DeviceChannelID] = append([]byte(nil), message.BootstrapToken.BootstrapToken...)
	return nil
}

func (service *MemoryService) GetBootstrapToken(_ context.Context, message *mdm.GetBootstrapToken) ([]byte, error) {
	channel, err := mdmboundary.ResolveEnrolmentChannel(&message.Enrollment)
	if err != nil {
		return nil, err
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	return append([]byte(nil), service.bootstrap[channel.DeviceChannelID]...), nil
}

func (service *MemoryService) GetToken(context.Context, *mdm.GetToken) ([]byte, error) {
	return nil, nil
}

func (service *MemoryService) DeclarativeManagementWithCertificate(_ context.Context, certificate *x509.Certificate, enrolment *mdm.Enrollment, endpoint string, data []byte) ([]byte, string, error) {
	if certificate == nil || enrolment == nil {
		return nil, "", ErrUnauthenticated
	}
	der := append([]byte(nil), certificate.Raw...)
	channel, err := mdmboundary.ResolveEnrolmentChannel(enrolment)
	if err != nil {
		return nil, "", ErrUnauthenticated
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	if _, ok := service.certs[channel.DeviceChannelID][sha256.Sum256(der)]; !ok {
		return nil, "", ErrUnauthenticated
	}
	if endpoint == "status" && !service.states[channel.NormalisedID].Enabled {
		return nil, "", ErrUnauthenticated
	}
	service.ddm[endpoint] = ddmMessage{endpoint: endpoint, data: append([]byte(nil), data...)}
	return nil, "", nil
}

func (service *MemoryService) DeclarativeManagement(_ context.Context, _ *mdm.Enrollment, endpoint string, data []byte) ([]byte, string, error) {
	if endpoint == "status" {
		return nil, "", ErrUnauthenticated
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	service.ddm[endpoint] = ddmMessage{endpoint: endpoint, data: append([]byte(nil), data...)}
	return nil, "", nil
}

func (service *MemoryService) Enrolment(normalisedID string) (EnrolmentState, bool) {
	service.mu.Lock()
	defer service.mu.Unlock()
	state, ok := service.states[normalisedID]
	state.UnlockToken = append([]byte(nil), state.UnlockToken...)
	return state, ok
}

func (service *MemoryService) Queue(normalisedID, commandUUID string) {
	service.mu.Lock()
	defer service.mu.Unlock()
	service.queues[normalisedID] = append(service.queues[normalisedID], commandUUID)
}

func (service *MemoryService) QueueLength(normalisedID string) int {
	service.mu.Lock()
	defer service.mu.Unlock()
	return len(service.queues[normalisedID])
}

func (service *MemoryService) HasBootstrapToken(deviceChannelID string) bool {
	service.mu.Lock()
	defer service.mu.Unlock()
	_, ok := service.bootstrap[deviceChannelID]
	return ok
}

func (service *MemoryService) HasCertificate(deviceChannelID string) bool {
	service.mu.Lock()
	defer service.mu.Unlock()
	return len(service.certs[deviceChannelID]) != 0
}

func (service *MemoryService) HasDDM(endpoint string) bool {
	service.mu.Lock()
	defer service.mu.Unlock()
	_, ok := service.ddm[endpoint]
	return ok
}

func deviceIDFor(normalisedID string) string {
	for index, character := range normalisedID {
		if character == ':' {
			return normalisedID[:index]
		}
	}
	return normalisedID
}
