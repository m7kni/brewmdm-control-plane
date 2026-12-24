package obs

import (
	"errors"
	"net/url"
	"os"
	"strings"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

const defaultServiceName = "brewmdm-control-plane"

var errInvalidResourceConfiguration = errors.New("invalid observability resource configuration")

// Valid reports whether the environment is a supported telemetry resource label.
func (environment Environment) Valid() bool {
	switch environment {
	case EnvironmentDevelopment, EnvironmentTest, EnvironmentPreprod, EnvironmentProduction:
		return true
	default:
		return false
	}
}

func (config Resource) telemetryEnvironment() Environment {
	if config.TelemetryEnvironment != "" {
		return config.TelemetryEnvironment
	}
	return config.DeploymentEnvironment
}

func (config Resource) validEnvironments() bool {
	switch config.DeploymentEnvironment {
	case EnvironmentDevelopment, EnvironmentTest, EnvironmentProduction:
		return config.telemetryEnvironment().Valid()
	default:
		return false
	}
}

// resolveTelemetryResource deliberately does not use the SDK environment
// detector: it accepts arbitrary identity/secret-bearing attributes, and its
// parsing diagnostics can contain supplied values. Only the closed keys and
// typed, authority-checked values below may reach any signal.
func resolveTelemetryResource(config Resource) (*resource.Resource, Resource, error) {
	if config.ReleaseVersion == "" || config.RuntimeName != RuntimeGo || !config.validEnvironments() {
		return nil, Resource{}, errInvalidResourceConfiguration
	}
	environment := string(config.telemetryEnvironment())
	serviceName := defaultServiceName
	switch config.Service {
	case ServiceControlPlane:
	case ServiceMDMAssets:
		serviceName = "brewmdm-mdm-assets"
	default:
		return nil, Resource{}, errInvalidResourceConfiguration
	}
	if ratio := config.TraceSampleRatio; ratio != nil && !(*ratio >= 0 && *ratio <= 1) {
		return nil, Resource{}, errInvalidResourceConfiguration
	}
	validServiceName := func(value string) bool {
		return value == serviceName || value == serviceName+"-"+string(config.DeploymentEnvironment)
	}
	config.serviceName = serviceName
	if attributes := strings.TrimSpace(os.Getenv("OTEL_RESOURCE_ATTRIBUTES")); attributes != "" {
		seen := make(map[string]bool)
		for _, pair := range strings.Split(attributes, ",") {
			key, encoded, ok := strings.Cut(pair, "=")
			key = strings.TrimSpace(key)
			if !ok || seen[key] {
				return nil, Resource{}, errInvalidResourceConfiguration
			}
			seen[key] = true
			// Reject unknown keys (including instance overrides) before even
			// decoding their values. Never return the key or parser cause.
			switch key {
			case "service.name", "service.version", "deployment.environment.name", "runtime.name", "brewmdm.schema.version":
			default:
				return nil, Resource{}, errInvalidResourceConfiguration
			}
			value, err := url.PathUnescape(strings.TrimSpace(encoded))
			if err != nil || value == "" {
				return nil, Resource{}, errInvalidResourceConfiguration
			}
			valid := false
			switch key {
			case "service.name":
				valid = validServiceName(value)
				config.serviceName = value
			case "service.version":
				valid = value == config.ReleaseVersion
			case "deployment.environment.name":
				valid = value == environment
			case "runtime.name":
				valid = value == string(config.RuntimeName)
			case "brewmdm.schema.version":
				valid = value == "1"
			}
			if !valid {
				return nil, Resource{}, errInvalidResourceConfiguration
			}
		}
	}
	// Validate even the shadowed resource service.name above; an explicit
	// service-name override must not hide invalid resource configuration.
	if name := strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME")); name != "" {
		if !validServiceName(name) {
			return nil, Resource{}, errInvalidResourceConfiguration
		}
		config.serviceName = name
	}
	// This is a per-process-runtime identity, not the persisted installation
	// identity. There is intentionally no caller-settable or environment field.
	instanceID, err := uuid.NewRandom()
	if err != nil {
		return nil, Resource{}, errors.New("observability runtime identity unavailable")
	}
	res := resource.NewSchemaless(
		attribute.String("service.name", config.serviceName),
		attribute.String("service.version", config.ReleaseVersion),
		attribute.String("deployment.environment.name", environment),
		attribute.String("runtime.name", string(config.RuntimeName)),
		attribute.Int("brewmdm.schema.version", 1),
		attribute.String("service.instance.id", instanceID.String()),
	)
	return res, config, nil
}

// GatewayResource returns a copy of the resolved identity, so existing gateway
// record fields agree with the resource used by all three telemetry signals.
// Instance identity is not caller config: InstanceID reads it back.
func (telemetry *Telemetry) GatewayResource() Resource { return telemetry.resource }

// InstanceID returns the per-process id every signal carries as
// service.instance.id. The node registry stores the same id, so a registry row
// and a trace name one process. It is the zero UUID for a resource built
// without one.
func (telemetry *Telemetry) InstanceID() uuid.UUID {
	if telemetry == nil {
		return uuid.Nil
	}
	return telemetry.instanceID
}

func resourceInstanceID(res *resource.Resource) uuid.UUID {
	if res == nil {
		return uuid.Nil
	}
	value, ok := res.Set().Value("service.instance.id")
	if !ok {
		return uuid.Nil
	}
	id, err := canonicalid.Read(value.AsString())
	if err != nil {
		return uuid.Nil
	}
	return id
}
